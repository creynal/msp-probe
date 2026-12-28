#!/bin/bash
# Mise à niveau et retour arrière de la sonde, à lancer en root par le RMM.
#
#   probe-rmm.sh upgrade <nouveau binaire> <sha256 attendu>
#   probe-rmm.sh rollback
#
# upgrade vérifie le binaire, sauvegarde l'ancien état, remplace, redémarre et
# contrôle. En cas d'échec, il revient seul à la version précédente.
# rollback revient à la version d'avant la dernière mise à niveau. Les données
# recueillies depuis sont conservées si l'ancienne version sait les lire,
# sinon elles sont mises de côté dans la sauvegarde.
#
# Codes : 0 réussi, 1 échec avec l'ancienne version de nouveau en service,
# 2 refusé avant tout changement, 3 intervention nécessaire.
# La première installation se fait avec « probe install ».
set -uo pipefail
umask 077

bin=/usr/local/bin/probe config=/etc/probe/config.toml state=/var/lib/probe
unit=/etc/systemd/system/probe.service backups=/var/backups/probe
start_timeout=${PROBE_START_TIMEOUT:-90}

say() { echo "probe-rmm : $*"; }
refuse() { say "refusé : $*" >&2; exit 2; }

# running attend un service qui vient d'enregistrer un signe de vie. Un état
# dégradé (API injoignable, câble débranché…) n'est pas un échec de la version.
running() {
	local end=$((SECONDS + start_timeout))
	while ((SECONDS < end)); do
		if systemctl is-active --quiet probe.service &&
			[[ $("$bin" status --json --config "$config" 2>/dev/null) == *'"running": true'* ]]; then
			# Un service qui redémarre en boucle est parfois actif.
			local pid; pid=$(systemctl show -p MainPID --value probe.service)
			sleep 5
			[[ $pid != 0 && $(systemctl show -p MainPID --value probe.service) == "$pid" ]] && return 0
		fi
		sleep 2
	done
	return 1
}

start() { systemctl reset-failed probe.service 2>/dev/null; systemctl start probe.service && running; }

# restore <sauvegarde> remet l'ancienne version en service.
restore() {
	local from=$1 code
	systemctl stop probe.service || return 1
	install -o root -g root -m 0755 "$from/probe" "$bin.old" && mv -f "$bin.old" "$bin" || return 1
	cp -p "$from/probe.service" "$unit" && cp -p "$from/config.toml" "$config" || return 1
	systemctl daemon-reload || return 1
	"$bin" status --config "$config" >/dev/null 2>&1; code=$?
	if [[ $code != 0 && $code != 4 ]]; then
		say "données illisibles par l'ancienne version : retour à la sauvegarde"
		rm -rf -- "$from/replaced"
		mv "$state" "$from/replaced" && cp -a "$from/state" "$state" || return 1
		# Une sonde enrôlée depuis garde son identité dans le réseau privé.
		if [[ -e $from/replaced/tsnet/enrolled && ! -e $state/tsnet/enrolled ]]; then
			rm -rf -- "$state/tsnet" && cp -a "$from/replaced/tsnet" "$state/tsnet" || return 1
		fi
	fi
	start
}

[[ $EUID -eq 0 ]] || refuse "à lancer en root"
exec 9>/run/probe-rmm.lock && flock -n 9 || refuse "une autre opération est en cours"

case "${1:-}" in
upgrade)
	[[ $# -eq 3 ]] || refuse "usage : upgrade <binaire> <sha256>"
	[[ -x $bin && -f $config && -f $unit && -d $state ]] || refuse "sonde non installée, utiliser « probe install »"
	# Copie privée : le fichier vérifié est bien celui qui sera installé.
	mkdir -p "$backups" && work=$(mktemp -d "$backups/.new-XXXXXX") || refuse "écriture impossible dans $backups"
	trap 'rm -rf -- "$work"' EXIT
	cp -- "$2" "$work/probe" && chmod 0700 "$work/probe" || refuse "binaire illisible"
	[[ $(sha256sum "$work/probe" | cut -d' ' -f1) == "${3,,}" ]] || refuse "somme de contrôle différente"
	"$work/probe" version >/dev/null 2>&1 || refuse "binaire inutilisable sur cette architecture"
	"$work/probe" check-config --config "$config" >/dev/null || refuse "configuration refusée par la nouvelle version"
	needed=$(($(du -sk "$state" "$bin" | awk '{s += $1} END {print s}') * 2 + 102400))
	(($(df -Pk "$backups" | awk 'NR == 2 {print $4}') > needed)) || refuse "espace disque insuffisant"

	backup=$backups/$(date -u +%Y%m%dT%H%M%SZ)
	systemctl stop probe.service || refuse "arrêt du service impossible"
	# Service arrêté : la copie du répertoire entier est cohérente.
	if ! { mkdir "$backup" && cp -a "$state" "$backup/state" && cp -p "$bin" "$unit" "$config" "$backup/" && sync; }; then
		rm -rf -- "$backup"
		say "sauvegarde impossible, version inchangée" >&2
		start && exit 1
		exit 3
	fi
	if "$work/probe" install --config "$config" && start; then
		ln -sfn "$backup" "$backups/last"
		# Deux sauvegardes suffisent.
		find "$backups" -mindepth 1 -maxdepth 1 -type d -name '2*Z' | sort | head -n -2 | xargs -r rm -rf --
		say "mise à niveau réussie : $("$bin" version | head -1)"
		exit 0
	fi
	say "la nouvelle version ne fonctionne pas, retour à la précédente" >&2
	journalctl -u probe.service -n 5 --no-pager -o cat >&2
	restore "$backup" && { say "version précédente de nouveau en service" >&2; exit 1; }
	say "retour arrière impossible, sauvegarde : $backup" >&2
	exit 3
	;;
rollback)
	[[ $# -eq 1 ]] || refuse "usage : rollback"
	backup=$(readlink -e "$backups/last") && [[ -x $backup/probe && -d $backup/state ]] || refuse "aucune sauvegarde"
	restore "$backup" || { say "retour arrière impossible, sauvegarde : $backup" >&2; exit 3; }
	rm -f "$backups/last"
	say "retour arrière réussi : $("$bin" version | head -1)"
	;;
*) refuse "usage : upgrade <binaire> <sha256> | rollback" ;;
esac
