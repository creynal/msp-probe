#!/bin/bash
# P11 lab: validates the ICMP, DNS and HTTPS measurements, and that there is no
# fallback when a tunnel goes down.
#
#   make lab-build && sudo scripts/lab-p11.sh
#
# eth0 plays the LAN and also leads to the "Internet", eth1 plays a VPN tunnel.
# Isolation and cleanup: see lab-common.sh. Duration: 2 to 4 minutes.
. "$(dirname "$0")/lab-common.sh"

cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24", "fd00:1::/64"]
[storage]
state_dir = "$work/state"
TOML
link() { # link <name> <path> <protocol> <target> <period> [extra line]
	printf '[[links]]\nname = "%s"\npath = "%s"\nprotocol = "%s"\ntarget = "%s"\nevery = "%s"\n%s\n' \
		"$1" "$2" "$3" "$4" "$5" "${6:-}" >>"$work/config.toml"
}
link box lan icmp 192.168.1.1 5s
link box6 lan icmp fd00:1::1 5s
link filtered lan icmp 192.168.1.66 5s
link absent lan icmp 192.168.1.99 5s 'timeout = "4s"'
link refused internet icmp 198.51.100.1 5s
link dns lan dns 192.168.1.1 10s 'query = "example.lab"'
link dns-unknown lan dns 192.168.1.1 10s 'query = "absent.lab"'
link web internet https https://203.0.113.10/ 30s
link web-certificate internet https https://203.0.113.10:8443/ 30s
link web-closed internet https https://203.0.113.10:9443/ 30s
link hq vpn icmp 10.9.0.1 5s 'interface = "eth1"'

create_network
# As on a real machine: the kernel uses it to report the addresses without an
# ARP answer.
ip -n "$probe_ns" link set lo up
in_probe sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
in_peer sysctl -qw net.ipv6.conf.peer0.disable_ipv6=0 net.ipv4.ip_forward=1
ip -n "$probe_ns" addr add 192.168.1.2/24 dev eth0
ip -n "$probe_ns" addr add fd00:1::2/64 dev eth0 nodad
ip -n "$probe_ns" addr add 10.9.0.2/24 dev eth1
ip -n "$probe_ns" route add default via 192.168.1.1
ip -n "$peer_ns" addr add 192.168.1.1/24 dev peer0
ip -n "$peer_ns" addr add fd00:1::1/64 dev peer0 nodad
ip -n "$peer_ns" addr add 203.0.113.10/32 dev peer0
ip -n "$peer_ns" addr add 10.9.0.1/24 dev peer1
ip -n "$peer_ns" route add unreachable 198.51.100.0/24

# serve <name> <labtool arguments...>
serve() {
	local name=$1; shift
	ip netns exec "$peer_ns" "$work/labtool" "$@" 2>"$work/$name.err" &
	pids+=($!)
	check "simulator $name ready" wait_for 5 "ready" "$work/$name.err"
}
serve silent respond peer0 192.168.1.66=00:11:22:00:00:66
serve dns dns 192.168.1.1 192.168.1.20=example.lab
serve web https 203.0.113.10:443 203.0.113.10 "$work/roots.pem"
serve web-certificate https 203.0.113.10:8443 203.0.113.11 "$work/roots.pem"
chmod 0644 "$work/roots.pem"
export SSL_CERT_FILE="$work/roots.pem" # the only authorities known to the probe

# A 5 min period ends at a fixed time: wait for the next one if the phase would
# overlap it.
align() {
	local left=$((300 - $(date +%s) % 300))
	((left > 50)) || { echo "Waiting for the next period: $left s"; sleep "$((left + 1))"; }
}
state() { as_user "$work/probe" status --config "$work/config.toml" >"$work/status.txt" 2>&1 || true; }
shows() { grep -q -- "$1" "$work/status.txt" || { cat "$work/status.txt"; return 1; }; }
result() { # result <link> <verdict> [cause]
	local line
	line=$(grep -- "^  $1 (" "$work/status.txt") || { echo "$1 absent"; return 1; }
	[[ $line == *"): $2,"* && $line == *"${3:-}"* ]] || { echo "$line"; return 1; }
	echo "${line#*): }"
}

echo "Phase 1: tunnel up"
align
start_probe
sleep 36
state
check "healthy service, despite failing targets" shows "Status: healthy"
stop_probe
state
check "ICMP" result box good median
check "ICMPv6" result box6 good median
check "ICMP filtered: silence, without a conclusion" result filtered "no answer" timeout
check "address absent from the LAN: reported" result absent failing unreachable
check "refusal by a router: reported" result refused failing unreachable
check "DNS" result dns good median
check "DNS, unknown name" result dns-unknown failing nxdomain
check "HTTPS" result web good median
check "HTTPS, invalid certificate" result web-certificate failing certificate
check "HTTPS, closed port" result web-closed failing refused
check "VPN" result hq good median
vpn_on_eth0() { grep -ci "0a090001" "$work/sniff0" || true; }
if [[ -s $work/sniff1 && $(vpn_on_eth0) -eq 0 ]]; then ok "VPN measurement went through the tunnel only"; else ko "VPN measurement went through the LAN"; fi

echo "Phase 2: tunnel down, target reachable through another path"
ip -n "$probe_ns" link del eth1
ip -n "$peer_ns" addr add 10.9.0.1/32 dev peer0
check "control: a fallback route exists" grep -q "via 192.168.1.1 dev eth0" <(ip -n "$probe_ns" route get 10.9.0.1)
align
start_probe
sleep 36
state
check "missing tunnel: reported" shows "link hq: unreachable (interface missing"
stop_probe
state
check "VPN not measured, no loss invented" result hq "not measured" interface
check "ICMP not affected" result box good median
check "HTTPS not affected" result web good median
if [[ $(vpn_on_eth0) -eq 0 ]]; then ok "no fallback through the LAN"; else ko "VPN measurement left through the LAN"; fi
if grep -qE '192\.168\.|10\.9\.|203\.0\.|198\.51\.' "$work/run.log"; then ko "address in the log"; else ok "no address in the log"; fi
finish
