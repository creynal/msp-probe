#!/bin/bash
# P19 and P20 checks with a real Net-SNMP agent, run as root INSIDE the
# disposable VM by scripts/lab-p15.sh. Installs packages: never run it
# elsewhere.
[[ $EUID -eq 0 && -e /etc/probe-lab-vm ]] || { echo "Reserved for the lab VM." >&2; exit 2; }
. /root/lab/repo/scripts/lab-common.sh

printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d # no service started
DEBIAN_FRONTEND=noninteractive dpkg -i /root/lab/debs/*.deb >"$work/dpkg.log" 2>&1 || { tail -20 "$work/dpkg.log"; exit 1; }
create_network
ip -n "$probe_ns" address add 192.168.1.250/24 dev eth0
ip -n "$peer_ns" address add 192.168.1.2/24 dev peer0
ip -n "$peer_ns" address add 192.168.1.3/24 dev peer0
ip -n "$peer_ns" address add 192.168.1.4/24 dev peer0
ip -n "$peer_ns" neighbor add 192.168.1.77 lladdr 00:11:22:00:00:42 dev peer0 nud permanent
port=$(ip -n "$peer_ns" -o link show peer0 | cut -d: -f1)
own=$(ip -n "$probe_ns" -o link show eth0 | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/')
mac=$(ip -n "$peer_ns" -o link show peer0 | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/')
mkdir "$work/agent" "$work/agent/state"
cat >"$work/agent/snmpd.conf" <<'CONF'
sysName switch-laboratory
sysServices 2
createUser probe-read SHA-256 "Synthetic-Auth-1" AES "Synthetic-Priv-1"
view all included .1
rouser probe-read authpriv -V all
rwcommunity Synthetic-Community-1 192.168.1.0/24
CONF
# Simulated bridge and LLDP; the IP neighbor table is that of the kernel.
{ cat "$work/agent/snmpd.conf"; cat <<CONF; } >"$work/agent/tables.conf"
override .1.3.6.1.2.1.17.1.4.1.2.1 integer $port
override .1.3.6.1.2.1.17.4.3.1.2.0.17.34.0.0.66 integer 1
override .1.0.8802.1.1.2.1.4.1.1.4.0.1.1 integer 4
override .1.0.8802.1.1.2.1.4.1.1.5.0.1.1 octet_str 0x001122000043
override .1.0.8802.1.1.2.1.4.1.1.9.0.1.1 octet_str "phone-laboratory"
CONF
cat >"$work/agent/profiles.conf" <<'CONF'
rwcommunity Synthetic-Community-1 192.168.1.0/24
override .1.3.6.1.2.1.43.10.2.1.4.7.1 counter 12345
override .1.3.6.1.2.1.43.11.1.1.6.7.1 octet_str "Black"
override .1.3.6.1.2.1.43.11.1.1.8.7.1 integer 200
override .1.3.6.1.2.1.43.11.1.1.9.7.1 integer 50
override .1.3.6.1.2.1.33.1.2.1.0 integer 2
override .1.3.6.1.2.1.33.1.4.1.0 integer 5
CONF
extra_agent() { # extra_agent <name> <address>
	mkdir "$work/agent/$1"
	ip netns exec "$peer_ns" env SNMP_PERSISTENT_DIR="$work/agent/$1" MIBS= snmpd -f -Lf "$work/agent/$1.log" -C -c "$work/agent/$1.conf" "udp:$2:161" &
	pids+=("$!")
}
extra_agent tables 192.168.1.3
extra_agent profiles 192.168.1.4
start_agent() {
	ip netns exec "$peer_ns" env SNMP_PERSISTENT_DIR="$work/agent/state" MIBS= snmpd -f -Lf "$work/agent/log" -C -c "$work/agent/snmpd.conf" \
		udp:192.168.1.2:161 &
	agent=$!; pids+=("$agent")
	sleep 3
}
start_agent

secret() { install -o "$user" -g "$group" -m 0600 /dev/stdin "$work/$1" <<<"$2"; }
secret auth Wrong-Password-1; secret priv Synthetic-Priv-1; secret community Synthetic-Community-1
cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
[storage]
state_dir = "$work/state"
[[snmp]]
name = "sw"
address = "192.168.1.2"
user = "probe-read"
auth_password_file = "$work/auth"
priv_password_file = "$work/priv"
every = "1m"
TOML
status() { as_user "$work/probe" status --config "$work/config.toml" "$@" 2>&1; }
wait_status() { local i; for ((i = 0; i < 90; i++)); do [[ $(status) == *"$1"* ]] && return 0; sleep 2; done; status; return 1; }
requests() { python3 - "$work/sniff0" <<'PY'
import sys
print(sum(1 for l in open(sys.argv[1]) if (f := bytes.fromhex(l.split()[1]))[12:14] == b"\x08\x00" and f[23] == 17 and f[36:38] == b"\x00\xa1"))
PY
}

# 1. Refused password: no new attempt.
start_probe
check "refused password" wait_status "SNMP sw: access denied (authentication password or protocol refused"
before=$(requests); sleep 130; after=$(requests)
[[ $before -gt 0 && $before == "$after" ]] && ok "no new attempt in two periods ($before requests)" || ko "requests: $before then $after"

# 2. File corrected, without restarting the probe.
secret auth Synthetic-Auth-1
check "recovery after the file is corrected" wait_status "SNMP sw: healthy"
expected() { python3 - "$work/live.json" "$mac" <<'PY'
import json, sys
devices = json.load(open(sys.argv[1]))["devices"]
found = [d for d in devices if any(i["mac"] == sys.argv[2] for i in d["interfaces"])]
assert len(devices) == 1 and len(found) == 1, "%d devices, of which %d with the card" % (len(devices), len(found))
a = found[0]["attributes"]
assert a["name"]["value"] == "switch-laboratory" and a["name"]["source"] == "snmp", a
assert a["snmp_object_id"]["value"].startswith("1.3.6.1.4.1.8072."), a
assert found[0]["last_seen"] and found[0]["documented_at"], found[0]
PY
}
wait_expected() { local i; for ((i = 0; i < 40; i++)); do inventory live.json; expected 2>/dev/null && break; sleep 5; done; expected; }
check "a single device, seen on the LAN and described by SNMP" wait_expected
sample() { # sample <condition on s, the last sample>
	local i
	for ((i = 0; i < 60; i++)); do
		status --json >"$work/status.json" || true
		python3 - "$work/status.json" "$1" <<'PY' && return 0
import json, sys
s = json.load(open(sys.argv[1]))["snmp"][0]["last_sample"]
port = next((p for p in (s or {}).get("interfaces", []) if p.get("name") == "peer0"), {})
sys.exit(not (s and eval(sys.argv[2])))
PY
		sleep 3
	done
	cat "$work/status.json"; return 1
}
check "interface counters over the period" sample '55000 < s.get("elapsed_ms", 0) < 70000 and 0 < port.get("in_octets", 0) < 1e6 and port["in_errors"] == 0'
echo "Memory of the probe: $(awk '/VmRSS|VmHWM/ {print $1, $2, $3}' "/proc/$service/status" | tr '\n' ' ')"

# 3. Agent stopped, then started again.
kill -TERM "$agent"
check "agent stopped" wait_status "SNMP sw: unreachable (no SNMP service"
check "uninterrupted listening" wait_status "capture eth0: healthy"
start_agent
check "restart recognized, counters not compared" sample 's["answered"] and s["restarted"] and "in_octets" not in port'
check "comparison resumed" sample 's["answered"] and not s["restarted"] and port.get("in_octets", 0) > 0'
stop_probe

# 4. SNMPv2c, allowed to write on this agent: nothing but reads.
cat >>"$work/config.toml" <<TOML
[[snmp]]
name = "legacy"
address = "192.168.1.3"
version = "2c"
community_file = "$work/community"
tables = true
every = "1m"
[[snmp]]
name = "profiles"
address = "192.168.1.4"
version = "2c"
community_file = "$work/community"
every = "1m"
TOML
start_probe
check "SNMPv2c read" wait_status "SNMP legacy: healthy"
check "clear-text community reported" bash -c "setpriv --reuid=$user --regid=$group --clear-groups $work/probe diagnostics --config $work/config.toml | grep -o 'the community travels in clear text'"
around() { python3 - "$work/live.json" "$own" "legacy peer0" <<'PY'
import json, sys
devices = json.load(open(sys.argv[1]))["devices"]
by = {i["mac"]: d for d in devices for i in d["interfaces"]}
assert sys.argv[2] not in by, "the probe discovered itself"
a, b = by["00:11:22:00:00:42"], by["00:11:22:00:00:43"]
value = lambda d, name: d["attributes"].get(name, {}).get("value")
assert value(a, "neighbor_addresses") == "192.168.1.77" and value(a, "switch_port") == sys.argv[3], a
assert value(b, "name") == "phone-laboratory" and value(b, "switch_port") == sys.argv[3], b
assert a["state"] == b["state"] == "external" and not a["last_seen"] and not a["addresses"], a
assert all(len(d["interfaces"]) == 1 for d in devices), devices
PY
}
wait_around() { local i; for ((i = 0; i < 60; i++)); do inventory live.json; around 2>/dev/null && break; sleep 5; done; around; }
check "neighbors read from the tables, without presence or merge, probe excluded" wait_around
check "printer and UPS read" python3 - <<PY
import json, subprocess
s = json.loads(subprocess.run(["$work/probe", "status", "--json", "--config", "$work/config.toml"], capture_output=True, user=$user, group=$group).stdout)
v = {x["name"]: x["last_sample"] for x in s["snmp"]}["profiles"]
assert v["printer"]["pages_total"] == 12345 and v["printer"]["supplies"][0]["percent"] == 25 and v["ups"]["output"] == "battery", v
PY
stop_probe
check "destinations and kinds of the requests" python3 - "$work/sniff0" <<'PY'
import collections, sys
seen, kinds = collections.Counter(), collections.Counter()
def tlv(b):
    n, at = b[1], 2
    if n & 0x80: at += n & 0x7f; n = int.from_bytes(b[2:at], "big")
    return b[0], b[at:at+n], b[at+n:]
for line in open(sys.argv[1]):
    f = bytes.fromhex(line.split()[1])
    if f[12:14] == b"\x08\x06": seen["ARP " + ".".join(map(str, f[38:42]))] += 1; continue
    if f[12:14] != b"\x08\x00": seen[f[12:14].hex()] += 1; continue
    seen["%s/%d/%d" % (".".join(map(str, f[30:34])), f[23], int.from_bytes(f[36:38], "big"))] += 1
    body = tlv(f[42:])[1]
    _, version, body = tlv(body)
    if version == b"\x01": kinds["%02x" % tlv(body)[2][0]] += 1
print(dict(seen), dict(kinds))
sys.exit(not set(seen) <= {"ARP 192.168.1.2", "ARP 192.168.1.3", "ARP 192.168.1.4", "192.168.1.2/17/161", "192.168.1.3/17/161", "192.168.1.4/17/161"} or set(kinds) != {"a0", "a5"})
PY
grep -qi "synthetic\|wrong\|-laboratory" "$work/run.log" && ko "secret or announced name in the log" || ok "neither secret nor announced name in the log"
finish
