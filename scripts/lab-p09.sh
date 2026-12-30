#!/bin/bash
# P09 lab: validates health, "probe status" and freshness after listening was
# interrupted, including by an unplugged cable.
#
#   make lab-build && sudo scripts/lab-p09.sh
#
# Isolation and cleanup: see lab-common.sh. Duration: about 4 minutes.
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
# status <expected code> <text>...
status() {
	local want=$1 code=0 text; shift
	as_user "$work/probe" status --config "$work/config.toml" >"$work/status.txt" 2>&1 || code=$?
	[[ $code -eq $want ]] || { echo "code $code, expected $want"; cat "$work/status.txt"; return 1; }
	for text; do grep -q -- "$text" "$work/status.txt" || { echo "\"$text\" absent"; cat "$work/status.txt"; return 1; }; done
}
within() { # within <seconds> <command...>: retries until it succeeds
	local limit=$((SECONDS + $1)) out; shift
	until out=$("$@" 2>&1); do
		((SECONDS < limit)) || { echo "$out"; return 1; }
		sleep 2
	done
}
talk() { # talk <seconds>: the chatty device announces itself every 5 s
	local limit=$((SECONDS + $1))
	while ((SECONDS < limit)); do in_peer "$work/labtool" arp peer0 $chatty 192.168.1.12; sleep 5; done
}

create_network
start_probe
in_peer "$work/labtool" arp peer0 $quiet 192.168.1.11
in_peer "$work/labtool" arp peer0 $chatty 192.168.1.12
check "healthy service, two new devices" within 20 status 0 "Status: healthy" "2 recent" "New in the last 24 h: 2"

# Unplugged cable: the interface stays up and no error is raised.
ip -n "$peer_ns" link set peer0 down
sleep 75
check "unplugged cable: reported, no device declared stale" \
	status 4 "no frame received" "0 recent, 0 stale, 0 known from another source, 2 undetermined"

# Plugged in again: only the device that is really absent becomes stale.
ip -n "$peer_ns" link set peer0 up
sleep 1
talk 80
check "plugged in again: one device recent, the other stale" within 15 status 0 "Status: healthy" "1 recent, 1 stale"
check "no duplicate novelty" status 0 "New in the last 24 h: 2"

# Interface down: explicit error.
ip -n "$probe_ns" link set eth0 down
check "interface down: cause shown" within 25 status 4 "capture eth0: unreachable"
ip -n "$probe_ns" link set eth0 up
check "interface up again" within 25 status 0 "Status: healthy"

stop_probe
check "service stopped: reported" status 4 "service stopped for"

if [[ ! -s $work/sniff0 && ! -s $work/sniff1 ]]; then ok "no frame sent"; else ko "frames sent"; fi
finish
