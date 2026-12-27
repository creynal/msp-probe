#!/bin/bash
# Laboratoire P07 : valide « probe run » avec une vraie capture Linux.
#
#   make lab-build && sudo scripts/lab-p07.sh
#
# Isolement et nettoyage : voir lab-common.sh. Durée : environ 40 secondes.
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
start_probe

# 3. Trames de référence, plus deux intrus qui doivent rester invisibles.
check "émission du jeu « box seule »" in_peer "$work/labtool" replay peer0 "$work/frames.txt"
in_peer "$work/labtool" arp peer1 00:11:22:00:00:e1 192.168.1.201
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e2 192.168.1.202 vlan
sleep 12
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
stop_probe
check "lecture après l'arrêt" inventory stopped.json
check "dernière observation enregistrée à l'arrêt" grep -q 00:11:22:00:00:e3 "$work/stopped.json"

# 6. Passivité, avec un témoin prouvant que l'enregistreur fonctionne.
if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "aucune trame émise"; else ko "trames émises :"; cat "$work"/sniff[01]; fi
in_probe "$work/labtool" arp eth0 00:11:22:00:00:e4 192.168.1.204
sleep 0.5
if [[ $(wc -l <"$work/sniff0") -eq 1 ]]; then ok "témoin : une émission est bien détectée"; else ko "témoin non détecté"; fi

finish
