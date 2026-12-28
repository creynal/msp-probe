# Base commune des laboratoires isolés, incluse par scripts/lab-p*.sh.
#
# Deux espaces réseau temporaires sont reliés par des paires virtuelles. Aucune
# interface de la machine n'est utilisée ni modifiée, et il n'existe aucune
# route vers le LAN. La sonde s'exécute sous le compte qui a lancé sudo, avec
# le seul droit CAP_NET_RAW. Tout est supprimé à la fin.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 2; }
user=${SUDO_UID:-0} group=${SUDO_GID:-0}
[[ $user -ne 0 ]] || { echo "À lancer avec sudo depuis un compte non root." >&2; exit 2; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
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
install -m 0644 "$root/testdata/${site:-box-seule}"/{frames.txt,inventory.json} "$work"
chmod 0755 "$work"
install -d -o "$user" -g "$group" -m 0700 "$work/state"
inventory() { as_user "$work/probe" inventory --json --config "$work/config.toml" >"$work/$1"; }

# Crée eth0 et eth1 côté sonde, peer0 et peer1 en face, et enregistre dans
# sniff0 et sniff1 tout ce que la sonde émet.
create_network() {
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
}

# Lance la sonde avec config.toml et attend le début de l'écoute.
start_probe() {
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
}

# Arrête la sonde et vérifie son code de sortie.
stop_probe() {
	local code=0
	kill -TERM "$service"
	timeout 15 tail --pid="$service" -f /dev/null || ko "arrêt trop long"
	wait "$service" || code=$?
	if [[ $code -eq 0 ]]; then ok "arrêt sur SIGTERM, code 0"; else ko "arrêt : code $code"; fi
}

finish() {
	echo "Journal de la sonde :"
	sed 's/^/       /' "$work/run.log"
	[[ $failed -eq 0 ]] && echo "RÉSULTAT : réussi" || echo "RÉSULTAT : échec"
	exit "$failed"
}
