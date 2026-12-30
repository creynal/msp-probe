#!/bin/bash
# Validation of the private transport in a real tailnet, reserved for tests.
#
#   make lab-build && scripts/lab-p14.sh
#
# Without sudo: everything happens in three in-memory Tailscale nodes, without
# touching the network or any Tailscale of this machine. A fake API and two lab
# probes join the tailnet. No real data is sent. How to prepare the tailnet is
# described in docs/tailnet.md.
#
# Three single-use keys are asked for, without being shown. They are deleted
# after use.
set -euo pipefail

[[ $EUID -ne 0 ]] || { echo "Run without sudo." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
[[ -x $root/dist/lab/labtool ]] || { echo "dist/lab/labtool missing: run \"make lab-build\"." >&2; exit 2; }

umask 077
work=$(mktemp -d /tmp/probe-lab.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM HUP

ask() { # ask <tag> <file>
	local key
	read -rsp "Single-use key with the tag $1: " key; echo
	[[ $key == tskey-auth-* ]] || { echo "Expected a \"tskey-auth-…\" key." >&2; exit 2; }
	mkdir -p "$(dirname "$2")"
	printf '%s\n' "$key" >"$2"
}
ask tag:ingest "$work/ingest.key"
ask "tag:probe (probe A)" "$work/probe-a/enroll.key"
ask "tag:probe (probe B)" "$work/probe-b/enroll.key"
echo

status=0
"$root/dist/lab/labtool" tailnet "$work" 2>&1 | tee "$root/dist/lab/result-p14.txt" || status=1
echo
echo "Result, with the names of the test machines: dist/lab/result-p14.txt"
echo "Then delete the remaining \"lab-…\" machines in the Tailscale console."
exit $status
