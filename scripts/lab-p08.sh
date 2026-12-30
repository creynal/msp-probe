#!/bin/bash
# Laboratoire P08 : valide les vérifications ARP et le DNS inverse.
#
#   make lab-build && sudo scripts/lab-p08.sh
#
# Isolement et nettoyage : voir lab-common.sh. Durée : environ 2 minutes.
. "$(dirname "$0")/lab-common.sh"

cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
exclusions = ["192.168.1.250", "192.168.1.128/28"]
recent_after = "1m"
[verification]
known_every = "1m"
discovery_segments = ["192.168.1.0/24"]
max_per_second = 20
[reverse_dns]
server = "192.168.1.53"
[storage]
state_dir = "$work/state"
TOML

create_network
ip -n "$probe_ns" addr add 192.168.1.2/24 dev eth0
ip -n "$probe_ns" addr add 10.9.0.2/24 dev eth1
ip -n "$peer_ns" addr add 192.168.1.53/24 dev peer0

# Appareils muets : ils ne parlent que si on les interroge. Le dernier est
# exclu, il ne doit donc jamais apparaître.
ip netns exec "$peer_ns" "$work/labtool" respond peer0 \
	192.168.1.20=00:11:22:00:00:0b 192.168.1.30=00:11:22:00:00:0c 192.168.1.250=00:11:22:00:00:ee 2>"$work/respond.err" &
pids+=($!)
ip netns exec "$peer_ns" "$work/labtool" dns 192.168.1.53 192.168.1.20=imprimante.lan 2>"$work/dns.err" &
dns=$!
pids+=("$dns")
check "simulateurs prêts" wait_for 5 "prêt" "$work/respond.err"
check "serveur DNS prêt" wait_for 5 "prêt" "$work/dns.err"

start_probe
# Adresse hors périmètre, suggérée par le réseau : à ne jamais interroger.
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e6 10.66.0.9

shown() { # shown <secondes> <texte> : attend un texte dans l'inventaire
	local i
	for ((i = 0; i < $1; i++)); do
		inventory current.json && grep -q -- "$2" "$work/current.json" && return 0
		sleep 1
	done
	echo "« $2 » absent après $1 s"; return 1
}
check "appareil muet découvert" shown 65 00:11:22:00:00:0b
check "nom trouvé par DNS inverse" shown 60 imprimante.lan
check "second appareil muet découvert" shown 5 00:11:22:00:00:0c

# Dernière vue de l'imprimante sur le LAN, quatre lignes avant sa première MAC.
last_seen() { grep -B 4 -m 1 '"mac": "00:11:22:00:00:0b"' "$work/$1" | grep '"last_seen"'; }
inventory before.json

# Panne DNS : l'écoute et les vérifications continuent.
kill "$dns"; wait "$dns" 2>/dev/null || true
for i in 1 2 3; do in_peer "$work/labtool" arp peer0 "00:11:22:00:00:f$i" "192.168.1.20$i"; done
check "panne DNS signalée" wait_for 60 "reverse DNS resolution incomplete" "$work/run.log"
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e5 192.168.1.205
check "écoute intacte pendant la panne DNS" shown 15 00:11:22:00:00:e5

refreshed() {
	local i
	for ((i = 0; i < 90; i++)); do
		inventory after.json && [[ -n $(last_seen after.json) && $(last_seen after.json) != "$(last_seen before.json)" ]] && return 0
		sleep 1
	done
	echo "dernière vue inchangée : $(last_seen before.json)"; return 1
}
check "appareil muet connu vérifié à nouveau" refreshed
stop_probe
inventory stopped.json
if grep -q 00:11:22:00:00:ee "$work/stopped.json"; then ko "appareil exclu interrogé"; else ok "appareil exclu resté invisible"; fi

# Tout ce que la sonde a émis, noyau compris.
check "émissions dans le périmètre et le budget" \
	"$work/labtool" audit "$work/sniff0" 192.168.1.2 192.168.1.0/24 192.168.1.250/32,192.168.1.128/28 192.168.1.53 20
if [[ -s $work/sniff1 ]]; then ko "émission sur l'interface non configurée"; else ok "aucune émission sur l'autre interface"; fi
finish
