#!/bin/bash
# Passive listening on a real, authorized LAN. The probe sends nothing.
#
#   make lab-build && sudo scripts/lan-passive.sh <interface> <segment> [minutes]
#
# sudo is only used to give CAP_NET_RAW to the probe, which runs under your
# account. Nothing is installed. Ctrl-C stops listening and writes the summary.
#
# The results go to ~/probe-lan/<date>, readable by you only:
#   summary.txt      figures only, without names or addresses
#   inventory.json   full inventory, not to be shared
set -euo pipefail

[[ $# -ge 2 && $# -le 3 ]] || { sed -n '2,11s/^# \{0,1\}//p' "$0" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 2; }
interface=$1 segment=$2 minutes=${3:-60}
[[ $minutes =~ ^[1-9][0-9]{0,4}$ ]] || { echo "Invalid duration: $minutes" >&2; exit 2; }
user=${SUDO_UID:-0} group=${SUDO_GID:-0}
[[ $user -ne 0 ]] || { echo "Run with sudo from a non-root account." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
home=$(getent passwd "$user" | cut -d: -f6)
out=$home/probe-lan/$(date +%Y%m%d-%H%M%S)

as_user() { setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs "$@"; }
save() { as_user tee "$out/$1" >/dev/null; } # never written by root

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

echo "Passive listening on $interface for $minutes min, until about $(date -d "+$minutes min" +%H:%M). Ctrl-C to stop earlier."
SECONDS=0 cpu=0 peak=? now=? written=0
while ((SECONDS < minutes * 60 && !stop)) && kill -0 "$service" 2>/dev/null; do
	sleep 2 || true
	# Last measurements before the process stops.
	cpu=$(awk '{print $14 + $15}' "/proc/$service/stat" 2>/dev/null) || break
	peak=$(awk '/VmHWM/ {print $2}' "/proc/$service/status" 2>/dev/null) || break
	now=$(awk '/VmRSS/ {print $2}' "/proc/$service/status" 2>/dev/null) || break
	written=$(awk '/^write_bytes/ {print $2}' "/proc/$service/io" 2>/dev/null) || break
done
elapsed=$SECONDS code=0
kill -TERM "$service" 2>/dev/null || true
trap '' INT TERM HUP # the summary runs to the end
while kill -0 "$service" 2>/dev/null; do sleep 0.2; done
wait "$service" || code=$?
service=

ip neigh show dev "$interface" | save neighbors.txt
as_user "$out/probe" inventory --json --config "$out/config.toml" | save inventory.json
{
	echo "System: $(uname -srm)"
	echo "Duration: $elapsed s, exit code $code"
	awk -v c="$cpu" -v s="$elapsed" -v h="$(getconf CLK_TCK)" 'BEGIN {printf "Processor: %.2f s, or %.3f %% of a core\n", c/h, s ? 100*c/h/s : 0}'
	echo "Memory: $now KB at the end of listening, $peak KB at most"
	echo "Disk writes: $((written / 1024)) KB. Local data: $(du -sk "$out/state" | cut -f1) KB"
	as_user "$out/labtool" summary "$out/inventory.json" "$out/neighbors.txt"
	echo "Log:"
	sed 's/^/  /' "$out/run.log"
} 2>&1 | as_user tee "$out/summary.txt"
echo
echo "Results: $out"
