#!/bin/bash
# Laboratoire P11 : valide les mesures ICMP, DNS et HTTPS, et l'absence de
# repli quand un tunnel tombe.
#
#   make lab-build && sudo scripts/lab-p11.sh
#
# eth0 joue le LAN et mène aussi à « Internet », eth1 joue un tunnel VPN.
# Isolement et nettoyage : voir lab-common.sh. Durée : 2 à 4 minutes.
. "$(dirname "$0")/lab-common.sh"

cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24", "fd00:1::/64"]
[storage]
state_dir = "$work/state"
TOML
link() { # link <nom> <chemin> <protocole> <cible> <période> [ligne supplémentaire]
	printf '[[links]]\nname = "%s"\npath = "%s"\nprotocol = "%s"\ntarget = "%s"\nevery = "%s"\n%s\n' \
		"$1" "$2" "$3" "$4" "$5" "${6:-}" >>"$work/config.toml"
}
link box lan icmp 192.168.1.1 5s
link box6 lan icmp fd00:1::1 5s
link filtre lan icmp 192.168.1.66 5s
link absent lan icmp 192.168.1.99 5s 'timeout = "4s"'
link refuse internet icmp 198.51.100.1 5s
link dns lan dns 192.168.1.1 10s 'query = "exemple.lab"'
link dns-inconnu lan dns 192.168.1.1 10s 'query = "absent.lab"'
link web internet https https://203.0.113.10/ 30s
link web-certificat internet https https://203.0.113.10:8443/ 30s
link web-ferme internet https https://203.0.113.10:9443/ 30s
link siege vpn icmp 10.9.0.1 5s 'interface = "eth1"'

create_network
# Comme sur une vraie machine : le noyau s'y signale les adresses sans réponse
# ARP.
ip -n "$probe_ns" link set lo up
in_probe sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
in_peer sysctl -qw net.ipv6.conf.peer0.disable_ipv6=0 net.ipv4.ip_forward=1
ip -n "$probe_ns" addr add 192.168.1.2/24 dev eth0
ip -n "$probe_ns" addr add fd00:1::2/64 dev eth0 nodad
ip -n "$probe_ns" addr add 10.9.0.2/24 dev eth1
ip -n "$probe_ns" route add default via 192.168.1.1
ip -n "$peer_ns" addr add 192.168.1.1/24 dev peer0
ip -n "$peer_ns" addr add fd00:1::1/64 dev peer0 nodad
ip -n "$peer_ns" addr add 203.0.113.10/32 dev peer0
ip -n "$peer_ns" addr add 10.9.0.1/24 dev peer1
ip -n "$peer_ns" route add unreachable 198.51.100.0/24

# serve <nom> <arguments de labtool...>
serve() {
	local name=$1; shift
	ip netns exec "$peer_ns" "$work/labtool" "$@" 2>"$work/$name.err" &
	pids+=($!)
	check "simulateur $name prêt" wait_for 5 "prêt" "$work/$name.err"
}
serve muet respond peer0 192.168.1.66=00:11:22:00:00:66
serve dns dns 192.168.1.1 192.168.1.20=exemple.lab
serve web https 203.0.113.10:443 203.0.113.10 "$work/roots.pem"
serve web-certificat https 203.0.113.10:8443 203.0.113.11 "$work/roots.pem"
chmod 0644 "$work/roots.pem"
export SSL_CERT_FILE="$work/roots.pem" # seules autorités connues de la sonde

# Une période de 5 min s'arrête à une heure fixe : attendre la suivante si la
# phase devait la chevaucher.
align() {
	local left=$((300 - $(date +%s) % 300))
	((left > 50)) || { echo "Attente de la période suivante : $left s"; sleep "$((left + 1))"; }
}
state() { as_user "$work/probe" status --config "$work/config.toml" >"$work/status.txt" 2>&1 || true; }
shows() { grep -q -- "$1" "$work/status.txt" || { cat "$work/status.txt"; return 1; }; }
result() { # result <lien> <verdict> [cause]
	local line
	line=$(grep -- "^  $1 (" "$work/status.txt") || { echo "$1 absent"; return 1; }
	[[ $line == *") : $2,"* && $line == *"${3:-}"* ]] || { echo "$line"; return 1; }
	echo "${line#*) : }"
}

echo "Phase 1 : tunnel actif"
align
start_probe
sleep 36
state
check "service sain, malgré des cibles en panne" shows "État : sain"
stop_probe
state
check "ICMP" result box bon médiane
check "ICMPv6" result box6 bon médiane
check "ICMP filtré : silence, sans conclusion" result filtre "aucune réponse" timeout
check "adresse absente du LAN : signalée" result absent "en échec" unreachable
check "refus d'un routeur : signalé" result refuse "en échec" unreachable
check "DNS" result dns bon médiane
check "DNS, nom inconnu" result dns-inconnu "en échec" nxdomain
check "HTTPS" result web bon médiane
check "HTTPS, certificat invalide" result web-certificat "en échec" certificate
check "HTTPS, port fermé" result web-ferme "en échec" refused
check "VPN" result siege bon médiane
vpn_on_eth0() { grep -ci "0a090001" "$work/sniff0" || true; }
if [[ -s $work/sniff1 && $(vpn_on_eth0) -eq 0 ]]; then ok "mesure VPN passée par le tunnel seulement"; else ko "mesure VPN passée par le LAN"; fi

echo "Phase 2 : tunnel tombé, cible joignable par un autre chemin"
ip -n "$probe_ns" link del eth1
ip -n "$peer_ns" addr add 10.9.0.1/32 dev peer0
check "témoin : une route de repli existe" grep -q "via 192.168.1.1 dev eth0" <(ip -n "$probe_ns" route get 10.9.0.1)
align
start_probe
sleep 36
state
check "tunnel absent : signalé" shows "mesure siege : inaccessible (interface absente"
stop_probe
state
check "VPN non mesuré, aucune perte inventée" result siege "non mesuré" interface
check "ICMP non affecté" result box bon médiane
check "HTTPS non affecté" result web bon médiane
if [[ $(vpn_on_eth0) -eq 0 ]]; then ok "aucun repli par le LAN"; else ko "mesure VPN partie par le LAN"; fi
if grep -qE '192\.168\.|10\.9\.|203\.0\.|198\.51\.' "$work/run.log"; then ko "adresse dans le journal"; else ok "aucune adresse dans le journal"; fi
finish
