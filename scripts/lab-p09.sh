#!/bin/bash
# Laboratoire P09 : valide la santé, « probe status » et la fraîcheur après
# une interruption de l'écoute, câble débranché compris.
#
#   make lab-build && sudo scripts/lab-p09.sh
#
# Isolement et nettoyage : voir lab-common.sh. Durée : environ 4 minutes.
. "$(dirname "$0")/lab-common.sh"

cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
recent_after = "1m"
[storage]
state_dir = "$work/state"
TOML

quiet=00:11:22:00:00:a1 chatty=00:11:22:00:00:a2
# status <code attendu> <texte>...
status() {
	local want=$1 code=0 text; shift
	as_user "$work/probe" status --config "$work/config.toml" >"$work/status.txt" 2>&1 || code=$?
	[[ $code -eq $want ]] || { echo "code $code, $want attendu"; cat "$work/status.txt"; return 1; }
	for text; do grep -q -- "$text" "$work/status.txt" || { echo "« $text » absent"; cat "$work/status.txt"; return 1; }; done
}
within() { # within <secondes> <commande...> : réessaie jusqu'au succès
	local limit=$((SECONDS + $1)) out; shift
	until out=$("$@" 2>&1); do
		((SECONDS < limit)) || { echo "$out"; return 1; }
		sleep 2
	done
}
talk() { # talk <secondes> : l'appareil bavard s'annonce toutes les 5 s
	local limit=$((SECONDS + $1))
	while ((SECONDS < limit)); do in_peer "$work/labtool" arp peer0 $chatty 192.168.1.12; sleep 5; done
}

create_network
start_probe
in_peer "$work/labtool" arp peer0 $quiet 192.168.1.11
in_peer "$work/labtool" arp peer0 $chatty 192.168.1.12
check "service sain, deux nouveaux appareils" within 20 status 0 "État : sain" "2 récents" "Nouveaux sur 24 h : 2"

# Câble débranché : l'interface reste active et aucune erreur n'est levée.
ip -n "$peer_ns" link set peer0 down
sleep 75
check "câble débranché : signalé, aucun appareil déclaré ancien" \
	status 4 "aucune trame reçue" "0 récents, 0 anciens, 0 connus par une autre source, 2 indéterminés"

# Rebranché : seul l'appareil réellement absent devient ancien.
ip -n "$peer_ns" link set peer0 up
sleep 1
talk 80
check "rebranché : un appareil récent, l'autre ancien" within 15 status 0 "État : sain" "1 récents, 1 anciens"
check "aucune nouveauté en double" status 0 "Nouveaux sur 24 h : 2"

# Interface coupée : erreur explicite.
ip -n "$probe_ns" link set eth0 down
check "interface coupée : cause affichée" within 25 status 4 "écoute eth0 : inaccessible"
ip -n "$probe_ns" link set eth0 up
check "interface rétablie" within 25 status 0 "État : sain"

stop_probe
check "service arrêté : signalé" status 4 "service arrêté depuis"

if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "aucune trame émise"; else ko "trames émises"; fi
finish
