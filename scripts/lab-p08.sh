#!/bin/bash
# P08 lab: validates the ARP checks and reverse DNS.
#
#   make lab-build && sudo scripts/lab-p08.sh
#
# Isolation and cleanup: see lab-common.sh. Duration: about 2 minutes.
. "$(dirname "$0")/lab-common.sh"

cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
exclusions = ["192.168.1.250", "192.168.1.128/28"]
recent_after = "1m"
[verification]
known_every = "1m"
discovery_segments = ["192.168.1.0/24"]
max_per_second = 20
[reverse_dns]
server = "192.168.1.53"
[storage]
state_dir = "$work/state"
TOML

create_network
ip -n "$probe_ns" addr add 192.168.1.2/24 dev eth0
ip -n "$probe_ns" addr add 10.9.0.2/24 dev eth1
ip -n "$peer_ns" addr add 192.168.1.53/24 dev peer0

# Silent devices: they speak only when asked. The last one is excluded, so it
# must never appear.
ip netns exec "$peer_ns" "$work/labtool" respond peer0 \
	192.168.1.20=00:11:22:00:00:0b 192.168.1.30=00:11:22:00:00:0c 192.168.1.250=00:11:22:00:00:ee 2>"$work/respond.err" &
pids+=($!)
ip netns exec "$peer_ns" "$work/labtool" dns 192.168.1.53 192.168.1.20=printer.lan 2>"$work/dns.err" &
dns=$!
pids+=("$dns")
check "simulators ready" wait_for 5 "ready" "$work/respond.err"
check "DNS server ready" wait_for 5 "ready" "$work/dns.err"

start_probe
# Out-of-scope address, suggested by the network: never to be queried.
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e6 10.66.0.9

shown() { # shown <seconds> <text>: waits for a text in the inventory
	local i
	for ((i = 0; i < $1; i++)); do
		inventory current.json && grep -q -- "$2" "$work/current.json" && return 0
		sleep 1
	done
	echo "\"$2\" absent after $1 s"; return 1
}
check "silent device discovered" shown 65 00:11:22:00:00:0b
check "name found through reverse DNS" shown 60 printer.lan
check "second silent device discovered" shown 5 00:11:22:00:00:0c

# Last sighting of the printer on the LAN, four lines before its first MAC.
last_seen() { grep -B 4 -m 1 '"mac": "00:11:22:00:00:0b"' "$work/$1" | grep '"last_seen"'; }
inventory before.json

# DNS failure: listening and checks continue.
kill "$dns"; wait "$dns" 2>/dev/null || true
for i in 1 2 3; do in_peer "$work/labtool" arp peer0 "00:11:22:00:00:f$i" "192.168.1.20$i"; done
check "DNS failure reported" wait_for 60 "reverse DNS resolution incomplete" "$work/run.log"
in_peer "$work/labtool" arp peer0 00:11:22:00:00:e5 192.168.1.205
check "listening unaffected by the DNS failure" shown 15 00:11:22:00:00:e5

refreshed() {
	local i
	for ((i = 0; i < 90; i++)); do
		inventory after.json && [[ -n $(last_seen after.json) && $(last_seen after.json) != "$(last_seen before.json)" ]] && return 0
		sleep 1
	done
	echo "last sighting unchanged: $(last_seen before.json)"; return 1
}
check "known silent device checked again" refreshed
stop_probe
inventory stopped.json
if grep -q 00:11:22:00:00:ee "$work/stopped.json"; then ko "excluded device queried"; else ok "excluded device remained invisible"; fi

# Everything the probe sent, kernel included.
check "traffic within the scope and the budget" \
	"$work/labtool" audit "$work/sniff0" 192.168.1.2 192.168.1.0/24 192.168.1.250/32,192.168.1.128/28 192.168.1.53 20
if [[ -s $work/sniff1 ]]; then ko "traffic on the interface that is not configured"; else ok "no traffic on the other interface"; fi
finish
