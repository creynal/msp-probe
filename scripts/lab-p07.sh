#!/bin/bash
# P07 lab: validates "probe run" with a real Linux capture.
#
#   make lab-build && sudo scripts/lab-p07.sh
#
# Isolation and cleanup: see lab-common.sh. Duration: about 40 seconds.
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

# 1. Missing permission: clear error, no elevation.
code=0
in_probe timeout 10 setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
	"$work/probe" run --config "$work/config.toml" >"$work/denied.log" 2>&1 || code=$?
if [[ $code -eq 1 ]] && grep -q CAP_NET_RAW "$work/denied.log"; then
	ok "without CAP_NET_RAW: explicit refusal, code 1"
else
	ko "without CAP_NET_RAW: code $code"; sed 's/^/       /' "$work/denied.log"
fi

# 2. Non-root account with CAP_NET_RAW only.
start_probe

# 3. Reference frames, plus two intruders that must remain invisible.
check "'box only' set sent" in_peer "$work/labtool" replay peer0 "$work/frames.txt"
in_peer "$work/labtool" arp peer1 00:11:22:00:00:e1 192.168.1.201
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e2 192.168.1.202 vlan
sleep 12
check "reading while listening" inventory live.json
check "inventory conforms, without the other interface or the tagged VLAN" \
	"$work/labtool" compare "$work/live.json" "$work/inventory.json"

# 4. Interface down, then up again.
ip -n "$probe_ns" link set eth0 down
check "interruption reported" wait_for 10 "capture unavailable" "$work/run.log"
ip -n "$probe_ns" link set eth0 up
check "listening restored" wait_for 15 "capture started" "$work/run.log" 2
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e3 192.168.1.203
sleep 0.5
echo "Memory of the probe: $(awk '/VmRSS/ {print $2, $3}' "/proc/$service/status")"

# 5. Clean shutdown right after a frame: it must be recorded.
stop_probe
check "reading after the shutdown" inventory stopped.json
check "last observation recorded on shutdown" grep -q 00:11:22:00:00:e3 "$work/stopped.json"

# 6. Passivity, with a control proving that the recorder works.
if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "no frame sent"; else ko "frames sent:"; cat "$work"/sniff[01]; fi
in_probe "$work/labtool" arp eth0 00:11:22:00:00:e4 192.168.1.204
sleep 0.5
if [[ $(wc -l <"$work/sniff0") -eq 1 ]]; then ok "control: a sent frame is detected"; else ko "control not detected"; fi

finish
