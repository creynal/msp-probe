#!/bin/bash
# Upgrades and rolls back the probe. Run as root by the RMM.
#
#   probe-rmm.sh upgrade <new binary> <expected sha256>
#   probe-rmm.sh rollback
#   probe-rmm.sh restart
#
# upgrade checks the binary, backs up the old state, replaces, restarts and
# verifies. On failure, it returns to the previous version by itself.
# rollback returns to the version before the last upgrade. The data collected
# since then is kept if the old version can read it, otherwise it is set aside
# in the backup. restart applies a new configuration and verifies in the same
# way, without going back.
#
# Exit codes: 0 success, 1 failure with the old version running again,
# 2 refused before any change, 3 manual action required.
# The first installation is done with "probe install".
set -uo pipefail
umask 077

bin=/usr/local/bin/probe config=/etc/probe/config.toml state=/var/lib/probe
unit=/etc/systemd/system/probe.service backups=/var/backups/probe
start_timeout=${PROBE_START_TIMEOUT:-90}

say() { echo "probe-rmm: $*"; }
refuse() { say "refused: $*" >&2; exit 2; }

# running waits for a service that has just recorded a heartbeat. A degraded
# status (API unreachable, cable unplugged...) is not a failure of the version.
running() {
	local end=$((SECONDS + start_timeout))
	while ((SECONDS < end)); do
		if systemctl is-active --quiet probe.service &&
			[[ $("$bin" status --json --config "$config" 2>/dev/null) == *'"running": true'* ]]; then
			# A service restarting in a loop is sometimes active.
			local pid; pid=$(systemctl show -p MainPID --value probe.service)
			sleep 5
			[[ $pid != 0 && $(systemctl show -p MainPID --value probe.service) == "$pid" ]] && return 0
		fi
		sleep 2
	done
	return 1
}

start() { systemctl reset-failed probe.service 2>/dev/null; systemctl start probe.service && running; }

# restore <backup> puts the old version back in service.
restore() {
	local from=$1 code
	systemctl stop probe.service || return 1
	install -o root -g root -m 0755 "$from/probe" "$bin.old" && mv -f "$bin.old" "$bin" || return 1
	cp -p "$from/probe.service" "$unit" && cp -p "$from/config.toml" "$config" || return 1
	systemctl daemon-reload || return 1
	"$bin" status --config "$config" >/dev/null 2>&1; code=$?
	if [[ $code != 0 && $code != 4 ]]; then
		say "data unreadable by the old version: restoring the backup"
		rm -rf -- "$from/replaced"
		mv "$state" "$from/replaced" && cp -a "$from/state" "$state" || return 1
		# A probe enrolled since then keeps its identity in the private network.
		if [[ -e $from/replaced/tsnet/enrolled && ! -e $state/tsnet/enrolled ]]; then
			rm -rf -- "$state/tsnet" && cp -a "$from/replaced/tsnet" "$state/tsnet" || return 1
		fi
	fi
	start
}

[[ $EUID -eq 0 ]] || refuse "must run as root"
exec 9>/run/probe-rmm.lock && flock -n 9 || refuse "another operation is in progress"

case "${1:-}" in
upgrade)
	[[ $# -eq 3 ]] || refuse "usage: upgrade <binary> <sha256>"
	[[ -x $bin && -f $config && -f $unit && -d $state ]] || refuse "probe not installed, use 'probe install'"
	# Private copy: the file that was checked is the one that gets installed.
	mkdir -p "$backups" && work=$(mktemp -d "$backups/.new-XXXXXX") || refuse "cannot write to $backups"
	trap 'rm -rf -- "$work"' EXIT
	cp -- "$2" "$work/probe" && chmod 0700 "$work/probe" || refuse "unreadable binary"
	[[ $(sha256sum "$work/probe" | cut -d' ' -f1) == "${3,,}" ]] || refuse "checksum mismatch"
	"$work/probe" version >/dev/null 2>&1 || refuse "binary not usable on this architecture"
	"$work/probe" check-config --config "$config" >/dev/null || refuse "configuration refused by the new version"
	needed=$(($(du -sk "$state" "$bin" | awk '{s += $1} END {print s}') * 2 + 102400))
	(($(df -Pk "$backups" | awk 'NR == 2 {print $4}') > needed)) || refuse "not enough disk space"

	backup=$backups/$(date -u +%Y%m%dT%H%M%SZ)
	systemctl stop probe.service || refuse "cannot stop the service"
	# Service stopped: the copy of the whole directory is consistent.
	if ! { mkdir "$backup" && cp -a "$state" "$backup/state" && cp -p "$bin" "$unit" "$config" "$backup/" && sync; }; then
		rm -rf -- "$backup"
		say "cannot back up, version unchanged" >&2
		start && exit 1
		exit 3
	fi
	if "$work/probe" install --config "$config" </dev/null && start; then # asks nothing
		ln -sfn "$backup" "$backups/last"
		# Two backups are enough.
		find "$backups" -mindepth 1 -maxdepth 1 -type d -name '2*Z' | sort | head -n -2 | xargs -r rm -rf --
		say "upgrade succeeded: $("$bin" version | head -1)"
		exit 0
	fi
	say "the new version does not work, returning to the previous one" >&2
	journalctl -u probe.service -n 5 --no-pager -o cat >&2
	restore "$backup" && { say "previous version running again" >&2; exit 1; }
	say "cannot roll back, backup: $backup" >&2
	exit 3
	;;
rollback)
	[[ $# -eq 1 ]] || refuse "usage: rollback"
	backup=$(readlink -e "$backups/last") && [[ -x $backup/probe && -d $backup/state ]] || refuse "no backup"
	restore "$backup" || { say "cannot roll back, backup: $backup" >&2; exit 3; }
	rm -f "$backups/last"
	say "rollback succeeded: $("$bin" version | head -1)"
	;;
restart)
	[[ $# -eq 1 ]] || refuse "usage: restart"
	[[ -x $bin && -f $config && -f $unit ]] || refuse "probe not installed, use 'probe install'"
	systemctl reset-failed probe.service 2>/dev/null
	if systemctl restart probe.service && running; then
		say "service running: $("$bin" version | head -1)"
		exit 0
	fi
	say "the service does not work" >&2
	journalctl -u probe.service -n 5 --no-pager -o cat >&2
	exit 3
	;;
*) refuse "usage: upgrade <binary> <sha256> | rollback | restart" ;;
esac
