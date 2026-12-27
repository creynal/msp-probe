#!/bin/bash
# Laboratoire P07 : valide « probe run » avec une vraie capture Linux.
#
#   make lab-build && sudo scripts/lab-p07.sh
#
# Deux espaces réseau temporaires sont reliés par des paires virtuelles. Aucune
# interface de la machine n'est utilisée ni modifiée, et il n'existe aucune
# route vers le LAN. La sonde s'exécute sous votre compte, avec le seul droit
# CAP_NET_RAW. Tout est supprimé à la fin. Durée : environ 40 secondes.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 2; }
user=${SUDO_UID:-0} group=${SUDO_GID:-0}
[[ $user -ne 0 ]] || { echo "À lancer avec sudo depuis un compte non root." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
for tool in probe labtool; do
	[[ -x $root/dist/lab/$tool ]] || { echo "dist/lab/$tool manquant : lancer « make lab-build » sans sudo." >&2; exit 2; }
done

probe_ns=probe-lab-$$-a peer_ns=probe-lab-$$-b
work=$(mktemp -d /tmp/probe-lab.XXXXXX)
pids=()
cleanup() {
	set +e
	for pid in "${pids[@]}"; do kill -KILL "$pid" 2>/dev/null; done
	wait 2>/dev/null
	ip netns del "$probe_ns" 2>/dev/null
	ip netns del "$peer_ns" 2>/dev/null
	rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

failed=0
ok() { echo "OK     $*"; }
ko() { echo "ÉCHEC  $*"; failed=1; }
check() { # check <description> <commande...>
	local what=$1 out; shift
	if out=$("$@" 2>&1); then ok "$what${out:+ ($out)}"; else ko "$what"; [[ -z $out ]] || sed 's/^/       /' <<<"$out"; fi
}
as_user() { setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs "$@"; }
in_probe() { ip netns exec "$probe_ns" "$@"; }
in_peer() { ip netns exec "$peer_ns" "$@"; }
wait_for() { # wait_for <secondes> <texte> <fichier> [occurrences]
	local i
	for ((i = 0; i < $1 * 10; i++)); do
		[[ $(grep -c -- "$2" "$3") -ge ${4:-1} ]] && return 0
		sleep 0.1
	done
	echo "« $2 » absent après $1 s"; return 1
}

echo "Système : $(uname -srm)"
install -m 0755 "$root"/dist/lab/{probe,labtool} "$work"
install -m 0644 "$root"/testdata/box-seule/{frames.txt,inventory.json} "$work"
chmod 0755 "$work"
install -d -o "$user" -g "$group" -m 0700 "$work/state"
cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
[storage]
state_dir = "$work/state"
TOML

# Les paires sont créées directement dans les espaces isolés. IPv6 est coupé
# pour que le noyau n'émette rien : toute trame viendrait de la sonde.
for ns in "$probe_ns" "$peer_ns"; do
	ip netns add "$ns"
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
done
for i in 0 1; do
	ip -n "$probe_ns" link add "eth$i" type veth peer name "peer$i" netns "$peer_ns"
	ip -n "$probe_ns" link set "eth$i" up
	ip -n "$peer_ns" link set "peer$i" up
done
for i in 0 1; do
	# Sans fonction, pour que $! soit le processus lui-même.
	ip netns exec "$peer_ns" "$work/labtool" sniff "peer$i" >"$work/sniff$i" 2>"$work/sniff$i.err" &
	pids+=($!)
	wait_for 5 "prêt" "$work/sniff$i.err"
done

# 1. Permission manquante : erreur claire, aucune élévation.
code=0
in_probe timeout 10 setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
	"$work/probe" run --config "$work/config.toml" >"$work/denied.log" 2>&1 || code=$?
if [[ $code -eq 1 ]] && grep -q CAP_NET_RAW "$work/denied.log"; then
	ok "sans CAP_NET_RAW : refus explicite, code 1"
else
	ko "sans CAP_NET_RAW : code $code"; sed 's/^/       /' "$work/denied.log"
fi

# 2. Compte non root avec CAP_NET_RAW seulement.
ip netns exec "$probe_ns" setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs \
	--inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw --bounding-set=-all,+net_raw \
	"$work/probe" run --config "$work/config.toml" >"$work/run.log" 2>&1 &
service=$!
pids+=("$service")
check "écoute démarrée" wait_for 10 "écoute démarrée" "$work/run.log"
rights=$(awk '/^(Uid|CapEff|CapPrm|CapBnd):/ {print $1 $2}' "/proc/$service/status" | sort | tr '\n' ' ')
if [[ $rights == "CapBnd:0000000000002000 CapEff:0000000000002000 CapPrm:0000000000002000 Uid:$user " ]]; then
	ok "compte $user, CAP_NET_RAW seulement"
else
	ko "droits inattendus : $rights"
fi

# 3. Trames de référence, plus deux intrus qui doivent rester invisibles.
check "émission du jeu « box seule »" in_peer "$work/labtool" replay peer0 "$work/frames.txt"
in_peer "$work/labtool" arp peer1 00:11:22:00:00:e1 192.168.1.201
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e2 192.168.1.202 vlan
sleep 12
inventory() { as_user "$work/probe" inventory --json --config "$work/config.toml" >"$work/$1"; }
check "lecture pendant l'écoute" inventory live.json
check "inventaire conforme, sans l'autre interface ni le VLAN étiqueté" \
	"$work/labtool" compare "$work/live.json" "$work/inventory.json"

# 4. Interface coupée puis rétablie.
ip -n "$probe_ns" link set eth0 down
check "coupure signalée" wait_for 10 "écoute indisponible" "$work/run.log"
ip -n "$probe_ns" link set eth0 up
check "écoute rétablie" wait_for 15 "écoute démarrée" "$work/run.log" 2
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e3 192.168.1.203
sleep 0.5
echo "Mémoire de la sonde : $(awk '/VmRSS/ {print $2, $3}' "/proc/$service/status")"

# 5. Arrêt propre juste après une trame : elle doit être enregistrée.
kill -TERM "$service"
code=0
timeout 15 tail --pid="$service" -f /dev/null || ko "arrêt trop long"
wait "$service" || code=$?
if [[ $code -eq 0 ]]; then ok "arrêt sur SIGTERM, code 0"; else ko "arrêt : code $code"; fi
check "lecture après l'arrêt" inventory stopped.json
check "dernière observation enregistrée à l'arrêt" grep -q 00:11:22:00:00:e3 "$work/stopped.json"

# 6. Passivité, avec un témoin prouvant que l'enregistreur fonctionne.
if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "aucune trame émise"; else ko "trames émises :"; cat "$work"/sniff[01]; fi
in_probe "$work/labtool" arp eth0 00:11:22:00:00:e4 192.168.1.204
sleep 0.5
if [[ $(wc -l <"$work/sniff0") -eq 1 ]]; then ok "témoin : une émission est bien détectée"; else ko "témoin non détecté"; fi

echo "Journal de la sonde :"
sed 's/^/       /' "$work/run.log"
[[ $failed -eq 0 ]] && echo "RÉSULTAT : réussi" || echo "RÉSULTAT : échec"
exit "$failed"
