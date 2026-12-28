#!/bin/bash
# Laboratoire P17 : LLMNR, NetBIOS, SSDP et LLDP avec une vraie capture Linux.
#
#   make lab-build && sudo scripts/lab-p17.sh
#   make build-linux && scripts/lab-p15.sh amd64 p17    le même dans une VM jetable, sans sudo
#
# Isolement et nettoyage : voir lab-common.sh. Durée : environ 30 secondes.
site=voisinage
. "$(dirname "$0")/lab-common.sh"

cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
[storage]
state_dir = "$work/state"
TOML

create_network
# Avec une adresse, la sonde pourrait joindre les URL annoncées ou répondre :
# le silence constaté plus bas vient donc bien d'elle.
ip -n "$probe_ns" address add 192.168.1.250/24 dev eth0

start_probe
check "émission du jeu « voisinage »" in_peer "$work/labtool" replay peer0 "$work/frames.txt"
sleep 12
check "lecture pendant l'écoute" inventory live.json
check "inventaire conforme" "$work/labtool" compare "$work/live.json" "$work/inventory.json"
if grep -q "piege\|http:" "$work/live.json" "$work/run.log"; then ko "URL annoncée conservée"; else ok "aucune URL annoncée conservée"; fi
stop_probe

if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "aucune trame émise : ni réponse, ni URL visitée"; else ko "trames émises :"; cat "$work"/sniff[01]; fi
in_probe timeout 2 bash -c '</dev/tcp/192.168.1.200/8080' 2>/dev/null || true
sleep 0.5
if [[ -s $work/sniff0 ]]; then ok "témoin : visiter l'URL piégée serait détecté"; else ko "témoin non détecté"; fi

finish
