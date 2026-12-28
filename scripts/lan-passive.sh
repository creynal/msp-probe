#!/bin/bash
# Écoute passive d'un LAN réel et autorisé. La sonde n'émet rien.
#
#   make lab-build && sudo scripts/lan-passive.sh <interface> <segment> [minutes]
#
# sudo sert seulement à donner CAP_NET_RAW à la sonde, qui s'exécute sous votre
# compte. Rien n'est installé. Ctrl-C arrête l'écoute et produit le résumé.
#
# Les résultats vont dans ~/probe-lan/<date>, lisible par vous seul :
#   resume.txt       chiffres seulement, sans nom ni adresse
#   inventory.json   inventaire complet, à ne pas diffuser
set -euo pipefail

[[ $# -ge 2 && $# -le 3 ]] || { sed -n '2,11s/^# \{0,1\}//p' "$0" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 2; }
interface=$1 segment=$2 minutes=${3:-60}
[[ $minutes =~ ^[1-9][0-9]{0,4}$ ]] || { echo "Durée invalide : $minutes" >&2; exit 2; }
user=${SUDO_UID:-0} group=${SUDO_GID:-0}
[[ $user -ne 0 ]] || { echo "À lancer avec sudo depuis un compte non root." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
home=$(getent passwd "$user" | cut -d: -f6)
out=$home/probe-lan/$(date +%Y%m%d-%H%M%S)

as_user() { setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs "$@"; }
save() { as_user tee "$out/$1" >/dev/null; } # jamais écrit par root

as_user bash -c 'umask 077; mkdir -p "$1" && cp "$2"/dist/lab/{probe,labtool} "$1"' - "$out" "$root"
save config.toml <<TOML
mode = "local"
[inventory]
interfaces = ["$interface"]
segments = ["$segment"]
[storage]
state_dir = "$out/state"
TOML
as_user "$out/probe" check-config --config "$out/config.toml"

service=
stop=0
trap 'stop=1' INT TERM HUP
trap '[[ -z $service ]] || kill -TERM "$service" 2>/dev/null || true' EXIT
as_user touch "$out/run.log"
setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs \
	--inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw --bounding-set=-all,+net_raw \
	"$out/probe" run --config "$out/config.toml" >"$out/run.log" 2>&1 &
service=$!

echo "Écoute passive de $interface pendant $minutes min, jusque vers $(date -d "+$minutes min" +%H:%M). Ctrl-C pour arrêter avant."
SECONDS=0 cpu=0 peak=? now=? written=0
while ((SECONDS < minutes * 60 && !stop)) && kill -0 "$service" 2>/dev/null; do
	sleep 2 || true
	# Dernières mesures avant l'arrêt du processus.
	cpu=$(awk '{print $14 + $15}' "/proc/$service/stat" 2>/dev/null) || break
	peak=$(awk '/VmHWM/ {print $2}' "/proc/$service/status" 2>/dev/null) || break
	now=$(awk '/VmRSS/ {print $2}' "/proc/$service/status" 2>/dev/null) || break
	written=$(awk '/^write_bytes/ {print $2}' "/proc/$service/io" 2>/dev/null) || break
done
elapsed=$SECONDS code=0
kill -TERM "$service" 2>/dev/null || true
trap '' INT TERM HUP # le résumé va au bout
while kill -0 "$service" 2>/dev/null; do sleep 0.2; done
wait "$service" || code=$?
service=

ip neigh show dev "$interface" | save neighbors.txt
as_user "$out/probe" inventory --json --config "$out/config.toml" | save inventory.json
{
	echo "Système : $(uname -srm)"
	echo "Durée : $elapsed s, code de sortie $code"
	awk -v c="$cpu" -v s="$elapsed" -v h="$(getconf CLK_TCK)" 'BEGIN {printf "Processeur : %.2f s, soit %.3f %% d un cœur\n", c/h, s ? 100*c/h/s : 0}'
	echo "Mémoire : $now Ko en fin d'écoute, $peak Ko au maximum"
	echo "Écritures disque : $((written / 1024)) Ko. Données locales : $(du -sk "$out/state" | cut -f1) Ko"
	as_user "$out/labtool" summary "$out/inventory.json" "$out/neighbors.txt"
	echo "Journal :"
	sed 's/^/  /' "$out/run.log"
} 2>&1 | as_user tee "$out/resume.txt"
echo
echo "Résultats : $out"
