# Common base of the isolated labs, included by scripts/lab-p*.sh.
#
# Two temporary network namespaces are linked by virtual pairs. No interface of
# the machine is used or changed, and there is no route to the LAN. The probe
# runs under the account that ran sudo, with CAP_NET_RAW as its only right.
# Everything is deleted at the end.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 2; }
user=${SUDO_UID:-0} group=${SUDO_GID:-0}
[[ $user -ne 0 ]] || { echo "Run with sudo from a non-root account." >&2; exit 2; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
for tool in probe labtool; do
	[[ -x $root/dist/lab/$tool ]] || { echo "dist/lab/$tool missing: run \"make lab-build\" without sudo." >&2; exit 2; }
done

probe_ns=probe-lab-$$-a peer_ns=probe-lab-$$-b
work=$(mktemp -d /tmp/probe-lab.XXXXXX)
pids=()
cleanup() {
	set +e
	for pid in "${pids[@]}"; do kill -KILL "$pid" 2>/dev/null; done
	wait 2>/dev/null
	ip netns del "$probe_ns" 2>/dev/null
	ip netns del "$peer_ns" 2>/dev/null
	rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

failed=0
ok() { echo "OK     $*"; }
ko() { echo "FAIL   $*"; failed=1; }
check() { # check <description> <command...>
	local what=$1 out; shift
	if out=$("$@" 2>&1); then ok "$what${out:+ ($out)}"; else ko "$what"; [[ -z $out ]] || sed 's/^/       /' <<<"$out"; fi
}
as_user() { setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs "$@"; }
in_probe() { ip netns exec "$probe_ns" "$@"; }
in_peer() { ip netns exec "$peer_ns" "$@"; }
wait_for() { # wait_for <seconds> <text> <file> [occurrences]
	local i
	for ((i = 0; i < $1 * 10; i++)); do
		[[ $(grep -c -- "$2" "$3") -ge ${4:-1} ]] && return 0
		sleep 0.1
	done
	echo "\"$2\" absent after $1 s"; return 1
}

echo "System: $(uname -srm)"
install -m 0755 "$root"/dist/lab/{probe,labtool} "$work"
install -m 0644 "$root/testdata/${site:-box-only}"/{frames.txt,inventory.json} "$work"
chmod 0755 "$work"
install -d -o "$user" -g "$group" -m 0700 "$work/state"
inventory() { as_user "$work/probe" inventory --json --config "$work/config.toml" >"$work/$1"; }

# Creates eth0 and eth1 on the probe side, peer0 and peer1 opposite, and records
# in sniff0 and sniff1 everything the probe sends.
create_network() {
	# The pairs are created directly in the isolated namespaces. IPv6 is off so
	# that the kernel sends nothing: any frame would come from the probe.
	for ns in "$probe_ns" "$peer_ns"; do
		ip netns add "$ns"
		ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
	done
	for i in 0 1; do
		ip -n "$probe_ns" link add "eth$i" type veth peer name "peer$i" netns "$peer_ns"
		ip -n "$probe_ns" link set "eth$i" up
		ip -n "$peer_ns" link set "peer$i" up
	done
	for i in 0 1; do
		# Without a function, so that $! is the process itself.
		ip netns exec "$peer_ns" "$work/labtool" sniff "peer$i" >"$work/sniff$i" 2>"$work/sniff$i.err" &
		pids+=($!)
		wait_for 5 "ready" "$work/sniff$i.err"
	done
}

# Starts the probe with config.toml and waits until it listens.
start_probe() {
	ip netns exec "$probe_ns" setpriv --reuid="$user" --regid="$group" --clear-groups --no-new-privs \
		--inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw --bounding-set=-all,+net_raw \
		"$work/probe" run --config "$work/config.toml" >"$work/run.log" 2>&1 &
	service=$!
	pids+=("$service")
	check "listening started" wait_for 10 "capture started" "$work/run.log"
	rights=$(awk '/^(Uid|CapEff|CapPrm|CapBnd):/ {print $1 $2}' "/proc/$service/status" | sort | tr '\n' ' ')
	if [[ $rights == "CapBnd:0000000000002000 CapEff:0000000000002000 CapPrm:0000000000002000 Uid:$user " ]]; then
		ok "account $user, CAP_NET_RAW only"
	else
		ko "unexpected rights: $rights"
	fi
}

# Stops the probe and checks its exit code.
stop_probe() {
	local code=0
	kill -TERM "$service"
	timeout 15 tail --pid="$service" -f /dev/null || ko "shutdown took too long"
	wait "$service" || code=$?
	if [[ $code -eq 0 ]]; then ok "shutdown on SIGTERM, code 0"; else ko "shutdown: code $code"; fi
}

finish() {
	echo "Log of the probe:"
	sed 's/^/       /' "$work/run.log"
	[[ $failed -eq 0 ]] && echo "RESULT: passed" || echo "RESULT: failed"
	exit "$failed"
}
