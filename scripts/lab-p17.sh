#!/bin/bash
# P17 lab: LLMNR, NetBIOS, SSDP and LLDP with a real Linux capture.
#
#   make lab-build && sudo scripts/lab-p17.sh
#   make build-linux && scripts/lab-p15.sh amd64 p17    the same in a disposable VM, without sudo
#
# Isolation and cleanup: see lab-common.sh. Duration: about 30 seconds.
site=neighborhood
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
# With an address, the probe could reach the announced URLs or answer: the
# silence observed below is therefore its own.
ip -n "$probe_ns" address add 192.168.1.250/24 dev eth0

start_probe
check "'neighborhood' set sent" in_peer "$work/labtool" replay peer0 "$work/frames.txt"
sleep 12
check "reading while listening" inventory live.json
check "inventory conforms" "$work/labtool" compare "$work/live.json" "$work/inventory.json"
if grep -q "trap\|http:" "$work/live.json" "$work/run.log"; then ko "announced URL kept"; else ok "no announced URL kept"; fi
stop_probe

if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "no frame sent: no answer, no URL visited"; else ko "frames sent:"; cat "$work"/sniff[01]; fi
in_probe timeout 2 bash -c '</dev/tcp/192.168.1.200/8080' 2>/dev/null || true
sleep 0.5
if [[ -s $work/sniff0 ]]; then ok "control: visiting the trapped URL would be detected"; else ko "control not detected"; fi

finish
