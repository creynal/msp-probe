#!/bin/bash
# P15 checks, run as root INSIDE the disposable VM by scripts/lab-p15.sh.
# They create an account and a service: never run them elsewhere.
set -uo pipefail
[[ $EUID -eq 0 && -e /etc/probe-lab-vm ]] || { echo "Reserved for the lab VM." >&2; exit 2; }
cd /root/lab || exit 2

failed=0
ok() { echo "OK     $*"; }
ko() { echo "FAIL   $*"; failed=1; }
check() { local what=$1 out; shift; if out=$("$@" 2>&1); then ok "$what${out:+ ($out)}"; else ko "$what"; [[ -z $out ]] || tail -15 <<<"$out" | sed 's/^/       /'; fi; }
equal() { [[ $1 == "$2" ]] || { echo "got \"$1\", expected \"$2\""; return 1; }; }
pid() { systemctl show -p MainPID --value probe.service; }
uuid() { probe status --json | sed -n 's/.*"probe_uuid": "\(.*\)".*/\1/p'; }
devices() { probe inventory --json | grep -c '"interfaces"'; }
up() { local i; for ((i = 0; i < 90; i++)); do [[ $(probe status --json 2>/dev/null) == *'"running": true'* ]] && return 0; sleep 2; done; systemctl status --no-pager probe.service; return 1; }
wait_status() { # wait_status <text>
	local i; for ((i = 0; i < 90; i++)); do [[ $(probe status 2>&1) == *"$1"* ]] && return 0; sleep 2; done; probe status; return 1; }
traffic() { ip neigh flush all; ping -c 2 -W 2 10.0.2.2 >/dev/null 2>&1; ping -c 1 -W 1 10.0.2.77 >/dev/null 2>&1; true; }
snapshot() { stat -c '%n %a %U:%G %Y %i' /usr/local/bin/probe /etc/probe /etc/probe/config.toml /etc/systemd/system/probe.service /var/lib/probe; getent passwd probe; }
field() { awk -v k="$1:" '$1 == k {print $2}' "/proc/$(pid)/status"; }
sum() { sha256sum "$1" | cut -d' ' -f1; }
rmm() { # rmm <expected code> <arguments...>
	local want=$1 code; shift
	/root/lab/probe-rmm.sh "$@"; code=$?
	equal "$code" "$want"; }

first() {
	echo "System: $(. /etc/os-release; echo "$PRETTY_NAME"), $(uname -rm), systemd $(systemctl --version | awk 'NR == 1 {print $2}')"
	check "installation refused without root" bash -c '! setpriv --reuid=65534 --regid=65534 --clear-groups /opt/lab/probe install --config /opt/lab/config.toml'
	check "first installation" ./probe install --config config.toml
	check "service started" systemctl start probe.service
	check "heartbeat recorded" up
	check "non-root account" bash -c "[[ $(field Uid) != 0 ]] && equal() { [[ \$1 == \$2 ]]; } && equal '$(ps -o user= -p "$(pid)" | tr -d ' ')' probe"
	check "only right: CAP_NET_RAW" equal "$(field CapEff) $(field CapPrm) $(field CapBnd)" "0000000000002000 0000000000002000 0000000000002000"
	check "NoNewPrivileges and seccomp active" equal "$(field NoNewPrivs) $(field Seccomp)" "1 2"
	check "no port listening" bash -c "! ss -Hlnptu | grep 'pid=$(pid),'"
	# As root in the namespace of the service: only the read-only mount prevents it.
	check "read-only file system outside the state" bash -c 'for f in /etc/probe/x /usr/local/bin/x /var/lib/x /root/x /boot/x; do nsenter -t $(pid) -m touch $f 2>/dev/null && { echo "$f accepted"; exit 1; }; done; nsenter -t $(pid) -m touch /var/lib/probe/x && rm /var/lib/probe/x'
	traffic
	check "one device observed" bash -c 'for i in $(seq 60); do n=$(probe inventory --json | grep -c "\"interfaces\""); ((n > 0)) && exit 0; sleep 2; done; exit 1'
	check "healthy status" probe_ok
	check "private state files" bash -c '! find /var/lib/probe -mindepth 0 \( -perm /077 -o ! -user probe \) | grep .'
	check "diagnostics without a problem" bash -c 'probe diagnostics | grep "Problems: none"'
	check "diagnostics refused to another account, without a leak" bash -c '! setpriv --reuid=65534 --regid=65534 --clear-groups probe diagnostics 2>/dev/null | grep 10.0.2'
	echo "INFO   $(systemd-analyze security probe.service --no-pager | tail -1 | tr -cd '[:print:]')"

	local before after p
	before=$(snapshot) p=$(pid)
	check "second installation" bash -c './probe install --config config.toml | grep "nothing changed"'
	after=$(snapshot)
	check "second installation without effect" equal "$after" "$before"
	check "service not disturbed" equal "$(pid)" "$p"

	systemctl kill -s KILL probe.service
	sleep 12
	check "restart after an abrupt stop" up
	check "clean shutdown" bash -c 'systemctl stop probe.service && journalctl -u probe.service -o cat -n 8 | grep "capture stopped"'
	check "reading as root, service stopped" bash -c 'probe status | grep "service stopped"'
	check "restart after this reading" bash -c 'systemctl start probe.service'
	check "state readable afterwards" up
	uuid >uuid; devices >devices; cat /proc/sys/kernel/random/boot_id >boot
}
probe_ok() { local i; for ((i = 0; i < 40; i++)); do probe status >/dev/null && return 0; sleep 2; done; probe status; return 1; }

second() {
	check "the VM has rebooted" bash -c '[[ $(cat /proc/sys/kernel/random/boot_id) != $(cat boot) ]]'
	check "service started at boot" up
	check "clean shutdown on reboot" bash -c 'journalctl -b -1 -u probe.service -o cat -n 8 | grep -q "capture stopped"'
	check "same identity" equal "$(uuid)" "$(cat uuid)"

	# Database of an earlier version, then upgrade and rollback.
	systemctl stop probe.service
	rm -rf /var/lib/probe/probe.db* && install -m 0755 probe-old /usr/local/bin/probe
	check "old version started" systemctl start probe.service
	check "old version in service" up
	traffic; sleep 15
	local id n; id=$(uuid) n=$(devices)
	check "one device known to the old version" bash -c "(($n > 0))"
	check "wrong checksum refused" rmm 2 upgrade ./probe "$(sum probe-old)"
	check "other architecture refused" rmm 2 upgrade ./probe-foreign "$(sum probe-foreign)"
	printf '#!/bin/sh\n[ "$1" = run ] && exit 1\n[ "$1" = install ] && exec install -m 0755 "$0" /usr/local/bin/probe\nexec /root/lab/probe "$@"\n' >broken; chmod +x broken
	export PROBE_START_TIMEOUT=60
	check "defective version: automatic rollback" rmm 1 upgrade ./broken "$(sum broken)"
	check "old version still there" equal "$(sum /usr/local/bin/probe) $(uuid)" "$(sum probe-old) $id"
	export PROBE_START_TIMEOUT=180
	check "upgrade" rmm 0 upgrade ./probe "$(sum probe)"
	check "new version, same identity" equal "$(sum /usr/local/bin/probe) $(uuid)" "$(sum probe) $id"
	check "devices kept" bash -c "(($(devices) >= $n))"
	check "rollback" rmm 0 rollback
	check "old version, same identity" equal "$(sum /usr/local/bin/probe) $(uuid)" "$(sum probe-old) $id"
	check "devices kept after the rollback" bash -c "(($(devices) >= $n))"
	check "private backups" equal "$(stat -c %a /var/backups/probe)" 700
	check "new upgrade" rmm 0 upgrade ./probe "$(sum probe)"

	# Sync requested but impossible: the sandbox accepts the node.
	sed 's/mode = "local"/mode = "sync"/' config.toml >sync.toml
	printf '[sync]\ntoken_file = "/etc/probe/token"\n' >>sync.toml
	echo synthetic-token-for-lab >/etc/probe/token
	install -o probe -g probe -m 0600 /dev/stdin /var/lib/probe/enroll.key <<<tskey-auth-synthetic
	check "incomplete sync refused without a terminal" bash -c '! ./probe install --config sync.toml </dev/null'
	check "switch to sync mode" bash -c './probe install --config sync.toml --api ingest.example.ts.net --customer acme --site headquarters && systemctl restart probe.service'
	check "customer and site kept" bash -c 'probe check-config --config /etc/probe/config.toml && grep -x "customer = \"acme\"" /etc/probe/config.toml && grep -x "site = \"headquarters\"" /etc/probe/config.toml'
	check "token permissions corrected" equal "$(stat -c '%a %U' /etc/probe/token)" "600 probe"
	check "service running" up
	local p; p=$(pid)
	check "missing private network reported" bash -c 'for i in $(seq 200); do probe status | grep -E "sync: (unreachable|access denied)" && exit 0; sleep 2; done; probe status; exit 1'
	check "service still running" equal "$(pid)" "$p"
	check "no TCP port listening" bash -c "! ss -Hlnpt | grep 'pid=$p,'"
	check "secrets absent from the log and the diagnostics" bash -c '! { journalctl -u probe.service -o cat; probe diagnostics; probe diagnostics --json; } | grep synthetic'
	# Installation script, on a probe already installed.
	mkdir -p release/probe-lab/deploy && cp probe "release/probe-lab/probe-linux-$(dpkg --print-architecture)" && cp probe-rmm.sh release/probe-lab/deploy/ && tar -C release -czf lab.tar.gz probe-lab
	script() { ./install.sh --unattended --archive lab.tar.gz --sha256 "$(sum lab.tar.gz)" "$@"; }
	p=$(pid)
	check "script: nothing to change" script
	check "script: service not disturbed" equal "$(pid)" "$p"
	check "script: wrong slug refused" bash -c '! ./install.sh --unattended --archive lab.tar.gz --sha256 '"$(sum lab.tar.gz)"' --site "Head Office"'
	check "script: new site and restart" script --site branch
	check "script: site recorded" grep -E "^site = .branch.$" /etc/probe/config.toml
	check "script: service restarted" bash -c "[[ $(pid) != 0 && $(pid) != $p ]]"
	echo "INFO   memory of the service: $(($(field VmRSS) / 1024)) MB, peak $(($(field VmHWM) / 1024)) MB"

	check "uninstallation refused without a confirmation" bash -c '! probe uninstall </dev/null && test -e /var/lib/probe/probe.db'
	check "uninstallation" probe uninstall --yes
	check "nothing left" bash -c '! ls -d /usr/local/bin/probe /etc/probe /var/lib/probe /var/backups/probe /etc/systemd/system/probe.service 2>/dev/null && ! id probe 2>/dev/null && ! pgrep -x probe'
}

# P16: the state is on a small separate disk, which others fill.
intact() { # checks a copy, the service may be running
	rm -rf copy && mkdir copy && cp /var/lib/probe/probe.db* copy/ && python3 - <<'PY'
import sqlite3
c = sqlite3.connect("copy/probe.db")
r = c.execute("PRAGMA integrity_check").fetchone()[0], len(c.execute("PRAGMA foreign_key_check").fetchall())
print(*r)
raise SystemExit(r != ("ok", 0))
PY
}
fill() { # fill <MiB to leave free>
	rm -f /var/lib/probe/filler
	local free; free=$(df -Pm /var/lib/probe | awk 'NR == 2 {print $4}')
	fallocate -l $(((free - $1) * 1048576)) /var/lib/probe/filler; }
disk() {
	truncate -s 400M /root/state.img && mkfs.ext4 -q -m 0 /root/state.img
	mkdir -p /var/lib/probe && echo '/root/state.img /var/lib/probe ext4 loop 0 0' >>/etc/fstab && mount /var/lib/probe && rmdir /var/lib/probe/lost+found
	sed 's/mode = "local"/mode = "sync"/' config.toml >sync.toml
	printf '[sync]\nhost = "ingest.example.ts.net"\ncustomer = "acme"\nsite = "headquarters"\ntoken_file = "/etc/probe/token"\n[[links]]\nname = "box"\npath = "lan"\nprotocol = "icmp"\ntarget = "10.0.2.2"\nevery = "5s"\n' >>sync.toml
	check "installation" ./probe install --config sync.toml
	install -o probe -g probe -m 0600 /dev/stdin /etc/probe/token <<<synthetic-token-for-lab
	check "service started" systemctl start probe.service
	check "heartbeat recorded" up
	uuid >uuid; local p; p=$(pid)
	fill 30
	check "almost full disk reported" wait_status "disk almost full"
	fill 0; dd if=/dev/zero of=/var/lib/probe/rest bs=4k 2>/dev/null
	echo "INFO   free bytes: $(df -PB1 /var/lib/probe | awk 'NR == 2 {print $4}')"
	for ((i = 0; i < 30; i++)); do traffic; sleep 5; done
	check "service still running, full disk" equal "$(pid)" "$p"
	check "reading possible, full disk" bash -c 'probe status; (($? == 0 || $? == 4))'
	rm -f /var/lib/probe/filler /var/lib/probe/rest
	sleep 75 # one heartbeat per minute
	check "recording resumed" up
	check "full disk cleared" bash -c 'for i in $(seq 40); do probe status | grep -q "disk almost full" || exit 0; sleep 3; done; exit 1'
	check "service never restarted" equal "$(pid)" "$p"
	check "database intact" intact
	traffic
	check "one device recorded before the cut" bash -c 'for i in $(seq 40); do n=$(probe inventory --json | grep -c "\"interfaces\""); ((n > 0)) && exit 0; sleep 3; done; exit 1'
	devices >devices; sync
	# The cut follows, while the probe is writing.
	for ((i = 0; i < 6; i++)); do traffic; sleep 2; done
}
power() {
	check "service restarted after the cut" up
	check "same identity" equal "$(uuid)" "$(cat uuid)"
	check "database intact" intact
	check "devices kept" bash -c "(($(devices) >= $(cat devices)))"
	check "previous stop not announced" bash -c '! journalctl -b -1 -u probe.service -o cat -n 3 | grep "capture stopped"'
}

export -f equal pid
mkdir -p /opt/lab && cp probe config.toml /opt/lab && chmod -R a+rX /opt/lab
"$1"
exit $failed
