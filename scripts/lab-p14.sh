#!/bin/bash
# Validation du transport privé dans un vrai tailnet, réservé aux tests.
#
#   make lab-build && scripts/lab-p14.sh
#
# Sans sudo : tout se passe dans trois nœuds Tailscale en mémoire, sans toucher
# au réseau ni au Tailscale éventuel de cette machine. Une fausse API et deux
# sondes de laboratoire rejoignent le tailnet. Aucune donnée réelle n'est
# envoyée. La préparation du tailnet est décrite dans docs/tailnet.md.
#
# Trois clés à usage unique sont demandées, sans être affichées. Elles sont
# supprimées après usage.
set -euo pipefail

[[ $EUID -ne 0 ]] || { echo "À lancer sans sudo." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
[[ -x $root/dist/lab/labtool ]] || { echo "dist/lab/labtool manquant : lancer « make lab-build »." >&2; exit 2; }

umask 077
work=$(mktemp -d /tmp/probe-lab.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM HUP

ask() { # ask <étiquette> <fichier>
	local key
	read -rsp "Clé à usage unique avec l'étiquette $1 : " key; echo
	[[ $key == tskey-auth-* ]] || { echo "Clé « tskey-auth-… » attendue." >&2; exit 2; }
	mkdir -p "$(dirname "$2")"
	printf '%s\n' "$key" >"$2"
}
ask tag:ingest "$work/ingest.key"
ask "tag:probe (sonde A)" "$work/probe-a/enroll.key"
ask "tag:probe (sonde B)" "$work/probe-b/enroll.key"
echo

status=0
"$root/dist/lab/labtool" tailnet "$work" 2>&1 | tee "$root/dist/lab/result-p14.txt" || status=1
echo
echo "Résultat, avec les noms des machines de test : dist/lab/result-p14.txt"
echo "Supprimer ensuite les machines « lab-… » restantes dans la console Tailscale."
exit $status
