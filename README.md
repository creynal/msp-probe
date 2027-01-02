# probe

A standalone network inventory and link quality probe for MSPs, for 64-bit Debian and Ubuntu (AMD64 and ARM64, including Raspberry Pi). The development rules are in `CLAUDE.md`, at the root of the repository, and the history is in [docs/progress.md](docs/progress.md).

**Status: P23, not ready for production.** Evidence, figures and open checks: [docs/qualification.md](docs/qualification.md). `probe run` listens to ARP, DHCPv4, NDP, mDNS/DNS-SD, LLMNR, NetBIOS, SSDP and LLDP on the configured interfaces, keeps the local inventory and measures the quality of the designated links. Installation with a single command, as a service, and upgrades through the RMM are described in [docs/operations.md](docs/operations.md). For on-site technicians: [docs/technician-guide.md](docs/technician-guide.md). Results reach the API through an embedded Tailscale node, see [docs/tailnet.md](docs/tailnet.md). The contract proposed to the API is in [docs/ingestion.md](docs/ingestion.md).

## Development

**Always build with `make`**: it removes unwanted Tailscale features, see [docs/tailnet.md](docs/tailnet.md). For a direct `go` command, reuse the build tags with `export GOFLAGS=$(make -s goflags)`.

Requirements: Go (minimum version in `go.mod`), a C compiler for the race tests, `make` and `file`.

```sh
make -j4 check          # format, modules, vet, tests, tests -race
make -j2 build-linux    # dist/probe-linux-amd64 and dist/probe-linux-arm64
make build-linux VERSION=0.1.0
scripts/release.sh 0.1.0 # archive for the RMM, from the last commit
```

The reference scenario, a site with only an Internet box, is in `testdata/box-only`: synthetic frames and the expected JSON inventory. `testdata/neighborhood` does the same for LLMNR, NetBIOS, SSDP and LLDP. `go test ./cmd/probe -run Replay` replays them from the decoders to the CLI. After an intended change, regenerate with `-update` and review the JSON diff.

Real capture is validated in an isolated virtual network, without touching the interfaces of the machine:

```sh
make lab-build
sudo scripts/lab-p07.sh    # passive listening, 40 s
sudo scripts/lab-p08.sh    # ARP checks and reverse DNS, 2 min
sudo scripts/lab-p09.sh    # health and listening interruptions, 4 min
sudo scripts/lab-p11.sh    # ICMP, DNS and HTTPS measurements, VPN going down, 2 to 4 min
sudo scripts/lab-p17.sh    # passive LLMNR, NetBIOS, SSDP and LLDP, 30 s
scripts/lab-p14.sh         # private transport, without sudo, in a real test tailnet
scripts/lab-p15.sh         # installation and upgrade, without sudo, in a disposable VM (after make build-linux)
scripts/lab-p15.sh amd64 p16   # full disk and power cut, same VM
LAB_DEBS=<folder> scripts/lab-p15.sh amd64 p18   # real Samba AD controller, same VM (see the script header)
LAB_DEBS=<folder> scripts/lab-p15.sh amd64 p19   # real Net-SNMP agent, same VM
```

## Usage

```sh
probe version
probe check-config --config examples/box-only.toml
probe run --config /etc/probe/config.toml                # default path
probe status --config /etc/probe/config.toml             # --json for the RMM
probe inventory --json --config /etc/probe/config.toml   # default path
probe inventory --table  # readable summary, one line per device
probe diagnostics                                        # rights, counters, visibility limits
probe install --config site.toml                         # systemd service, as root; --help for the options
probe show-conf                                          # the installed configuration, as root
probe uninstall                                          # deletes the service and all its data, as root
probe help
```

`probe version` shows the Git revision recorded at build time: `unknown` without a commit, with a `-dirty` suffix if the working tree was modified.

## Configuration

Start from [examples/box-only.toml](examples/box-only.toml). Any unknown key is rejected, including those of modules not developed yet.

| Key | Required | Rule |
|---|---|---|
| `mode` | yes | `"local"`: nothing is sent. `"sync"`: see "Sending results" |
| `inventory.interfaces` | yes | Exact names, no pattern. `lo` is rejected |
| `inventory.segments` | yes | RFC 1918 networks (`/16` at the widest) or `fc00::/7` (`/48` at the widest), without overlap |
| `inventory.exclusions` | no | Addresses or networks inside a segment |
| `inventory.recent_after` | no | Duration from `1m` to `168h`, default `15m` |
| `verification.known_every` | no | Duration from `1m` to `24h`. If absent, known devices are not checked |
| `verification.discovery_segments` | no | IPv4 networks inside a segment, `/22` at the widest. If absent, no discovery |
| `verification.discovery_every` | no | Duration from `1h` to `168h`, default `24h` |
| `verification.max_per_second` | no | From 1 to 20 ARP requests per second, default 5 |
| `reverse_dns.server` | no | Private address of the server. If absent, no DNS query |
| `reverse_dns.every` | no | Duration from `1h` to `168h` before a name is asked for again, default `24h` |
| `[directory]` | no | Reads Active Directory, see "Directory" |
| `[dhcp_windows]` | no | Imports leases, see "Windows DHCP leases" |
| `[identification]` | no | Contacts the services of unknown devices, see "Identification" |
| `[[snmp]]` | no | Network devices to read, see "SNMP" |
| `timezone` | with `hours` or `days` | Time zone of these keys, for example `"Europe/Paris"`, at the top of the file. Required because many machines are set to UTC |
| `[[links]]` | no | Up to 50 targets to measure, see "Link measurements" |
| `[[throughput]]` | no | Throughput tests, see "Throughput" |
| `[sync]` | if `mode = "sync"` | See "Sending results". Rejected in `local` mode |
| `storage.state_dir` | no | Absolute path, default `/var/lib/probe` |
| `storage.max_megabytes` | no | Maximum size of this directory, from 50 to 5000, default 500 |

Limits: a site whose LAN uses public addresses, IPv4 or global IPv6, cannot declare them as a segment. `check-config` does not check that the interfaces exist on the machine.

## Listening

`probe run` stays in the foreground until SIGTERM or SIGINT and writes its log to standard error, without any device name or address.

- **Rights**: Linux and `CAP_NET_RAW`, without being root. Without this capability, the command stops with code 1.
- **Passive by default**: nothing is sent without a `[verification]`, `[reverse_dns]`, `[directory]`, `[identification]`, `[[snmp]]`, `[[links]]` or `[[throughput]]` section. The network card accepts all multicast, which NDP requires, but is not put in promiscuous mode. A filter in the kernel discards all other traffic.
- **Interfaces**: only those in `inventory.interfaces`, Ethernet or Wi-Fi. A missing or down interface is retried every 5 s without affecting the others.
- **VLAN**: tagged frames are ignored. A VLAN is observed through its own interface, prepared by the administrator.
- **Writes**: a new device is recorded within 10 s. A known device is confirmed at most every 5 min, or more often if `recent_after` is below 15 min. `last_seen` may therefore lag by as much. The last observations are recorded on shutdown.
- **Losses**: counted and reported in the log, at most once a minute.
- The machine that hosts the probe does not appear in the inventory.

## Health

`probe status` reads the database without changing it, whether or not the service is running, and names no device. It returns code 0 if everything is healthy and 4 if a problem is reported. While the probe waits for its approval in the API, and without a problem, it only shows this, with the customer and the site; `--json` does not change.

- **Service**: `run` records a heartbeat every minute. After 3 min of silence, the service is considered interrupted.
- **Collectors**: `healthy`, `partial`, `unreachable`, `denied`, `disabled` (not configured) or `pending` (no result yet). The last two have no `since` date in the JSON.
- **Capture without frames**: reported after `recent_after`, because an unplugged cable raises no error.
- **Coverage** of a segment: `covered` (listening and ARP discovery), `partial` (listening only: silent devices remain invisible) or `invisible` (no device seen recently). Even `covered` does not guarantee that everything is seen.
- **New devices**: a single event per device, when it is first present on the LAN. A mere DHCP assignment creates none. On first start, all devices are new. A renewed private MAC counts as a new device.

## Active checks

Optional, see [examples/verification.toml](examples/verification.toml). Validate their impact with the security team before enabling them at a customer site.

- **ARP only**: no ICMP, no port scan. ARP does not cross a router, and a PC that blocks ping still answers it.
- **Known devices** (`known_every`): only those that stayed silent for half of this duration are asked again, and no longer after 24 h of silence.
- **Discovery** (`discovery_segments`): each address is asked for once per period. A first pass takes place 30 s after each start.
- **Scope**: just before sending, each address must be in a declared segment, outside the exclusions and in the network of the interface. The interface must therefore have an IPv4 address in this segment.
- **Reverse DNS**: one question at a time, only to the configured server, for the addresses observed in the segments. The resulting name has low confidence, because a record may be outdated. A DNS failure is reported in the log, retried every 5 min and does not affect listening.

Limits: IPv6 is not actively checked. A router or repeater that answers ARP for other machines (proxy ARP) will be given their addresses, especially during a discovery.

## Identification

Optional, see [examples/identification.toml](examples/identification.toml). When listening is not enough, the probe asks the devices that remain unknown or incomplete what their usual services say of themselves.

**No method guarantees that an EDR stays silent.** Before enabling it, follow [docs/operations.md](docs/operations.md#enabling-identification): agreement of the security team, address of the probe declared, trial on a pilot site. The probe makes little noise, but it does not hide.

| Key | Required | Rule |
|---|---|---|
| `identification.enabled` | yes | `true` to enable it. Without it, no service is contacted |
| `identification.ssh`, `ipp`, `http` | no | `true` by default. Ports 22, 631 and 80 |
| `identification.smb`, `rdp` | no | `false` by default: closely watched by the EDR. Ports 445 and 3389 |
| `identification.after` | no | Duration from `1h` to `168h`, default `24h`: observation by the other methods first |
| `identification.every` | no | Duration from `24h` to `720h`, default `168h`, before the same service of a device is contacted again, whatever its answer |
| `identification.hours`, `days` | no | As for the links, with `timezone` |

| Service | Exchange | Kept |
|---|---|---|
| SSH | Identification lines only | `ssh_banner` |
| IPP | `Get-Printer-Attributes`, two attributes | Type, model, vendor. Nothing for a printer shared by CUPS |
| HTTP | One `GET /`, without following a redirect or a link | `http_server`, `http_title`, `http_realm`, without a serial number |
| SMB | Negotiation, then the challenge that precedes authentication | Name of the machine, `smb_build`. The name of the domain is not kept |
| RDP | Negotiation only, without TLS or a session | `rdp_security` |

- **No account is ever presented**, not even an anonymous or default one. The probe names itself to SSH and HTTP (`msp_probe_inventory`, `msp-probe-inventory`).
- **Who**: devices present now, whose type is unknown, workstations and servers without an OS, and others without a model. Never a smartphone, a tablet or an Apple device. Exclusions apply.
- **Where**: IPv4 in a declared segment and in the network of the interface, never through a router.
- **Pace**: one connection at a time, at least 12 s between two, and at least 10 min between two services of the same device. It stops as soon as the device is identified. Contacts are remembered across restarts.
- **Attribution**: an answer is dropped if the address changed hands meanwhile. It does not count as presence on the LAN.
- **Traces**: each contact may leave a line in the log of the device, for example an SSH connection closed before authentication.

Limits: the Windows firewall often blocks SMB and RDP, and RDP teaches little. HTTPS is not read, because the certificates of devices cannot be validated. Port 9100 is never contacted: some printers print what they receive there.

## Directory

Optional, see [examples/directory.toml](examples/directory.toml). The probe reads the computer accounts of Active Directory to complete name, system and version. Without a directory, everything else works the same.

| Key | Required | Rule |
|---|---|---|
| `directory.server` | yes | Full name of the domain controller, checked against its certificate |
| `directory.address` | yes | Its private IP address. The port is always 636 (LDAPS) |
| `directory.base_dn` | yes | Where to search, for example the organizational unit of the site |
| `directory.bind_user` | yes | Dedicated read-only account, in the form `account@domain` |
| `directory.password_file` | yes | File in mode 0600 containing its password |
| `directory.ca_file` | no | Internal authority of the domain. If absent, those of the system |
| `directory.dns_server` | no | DNS server of the domain, a private address, default `address` |
| `directory.every` | no | Duration from `1h` to `168h`, default `6h` |

- **Read-only**: one authentication and paged searches, limited to enabled computers and five attributes. No user is read, and referrals to other servers are ignored.
- **Presence**: the directory proves none. A computer never seen on the LAN has the `external` state and does not count as a new device.
- **Matching**: AD does not know MAC addresses. A computer is linked to a seen device only if two clues agree: the device announced this name itself (DHCP, LLMNR, NetBIOS, mDNS), and the DNS of the domain gives the IP address it uses. Otherwise the two remain separate, so a PC may appear twice.
- **Refused account**: no new attempt for 24 h, so as not to lock the account, unless the password file changes. A service restart also triggers an attempt.
- **Failure**: reported by `probe status`, retried every 5 min and then up to once an hour. Nothing is erased.
- **Deletion**: a computer removed from the directory and absent from the LAN is forgotten after 30 days, if the directory remained readable.
- **Limit**: 5000 computers. Beyond that, restrict `base_dn`.

A machine on the LAN that spoofs both the name and the address of a domain computer would be taken for it: the probe does not authenticate devices.

## Windows DHCP leases

Optional, see [examples/dhcp-windows.toml](examples/dhcp-windows.toml). The probe reads a file exported by the DHCP server and delivered by the RMM. It never connects to this server. Setup, format and rules are in [docs/windows-dhcp-import.md](docs/windows-dhcp-import.md).

| Key | Required | Rule |
|---|---|---|
| `dhcp_windows.file` | yes | Absolute path of the file, which must not be writable by every account |
| `dhcp_windows.scopes` | no | Private IPv4 networks of the site, by default those of `inventory.segments`. Other leases are ignored |
| `dhcp_windows.max_age` | no | Maximum age of the export, from `1h` to `168h`, default `24h` |

A lease does not prove the presence of the device and merges nothing.

## SNMP

Optional, see [examples/snmp.toml](examples/snmp.toml). The probe reads the identity, model, availability and interface counters of the designated devices. One `[[snmp]]` block per device, 32 at most.

| Key | Required | Rule |
|---|---|---|
| `name` | yes | 1 to 32 lowercase letters, digits, `-` or `_`, without duplicates |
| `address` | yes | Private IP address, not excluded. The port is always 161 (UDP) |
| `version` | no | `3` by default. `2c` only if explicitly requested |
| `user` | with v3 | Read-only account, reserved for the probe |
| `auth_protocol` | no | `sha256` by default, `sha512` or `sha` |
| `priv_protocol` | no | `aes` (128 bits) by default, `aes256`, or `aes256c` for the Cisco variant |
| `auth_password_file`, `priv_password_file` | with v3 | Files in mode 0600, at least 8 characters |
| `community_file` | with v2c | File in mode 0600 containing the community |
| `tables` | no | `true` to also read what the device knows about other devices. `false` by default |
| `every` | no | Duration from `1m` to `1h`, default `5m` |

- **Read-only**: only GET and GETBULK requests, never SET. No community is guessed. Contact and location are not read.
- **SNMPv3** is always authenticated and encrypted. MD5 and DES are rejected. **SNMPv2c** sends the community in clear text: never give it write access.
- **Limits per read**: 1 min, 400 requests, 4 MiB, 512 interfaces. At most four devices at a time.
- **Refused account**: no new attempt for 24 h, or one hour if these credentials have already worked, unless the password file changes or the service restarts. With v2c, a refused community cannot be told apart from a device that is off: attempts are spaced out up to one hour as long as the device has never answered.
- **Matching**: the device is linked to one seen on the LAN only if the card that uses the address is among its interfaces. Behind a router, it is identified by its own MAC address and remains `external`. An SNMP answer does not count as presence on the LAN.
- **Counters**: differences between two reads. After a restart, a reset or a doubt, the counter is absent, see [docs/measurements.md](docs/measurements.md#snmp-samples).
- **Network tables** (`tables = true`), read every 30 min: MAC addresses per port and VLAN of a switch, LLDP neighbors, IP neighbors of a router. They add `switch_port`, `vlan` and `neighbor_addresses` to known devices, and create as `external` those that the probe does not see. They never prove a presence and merge no device.
- **`switch_port`** (`<name> <port>`) is absent if the port leads to another switch or a Wi-Fi access point: LLDP neighbor of this kind, switch configured here, or more than 3 addresses on the port. Behind a small unmanaged switch, the port shown is the one that leads to it. Reading all the switches of the site improves this.
- **Incomplete tables**: reported in `status`, and no port is then deduced. Limit of 5,000 rows per table. IPv6 neighbors and vendor-specific tables are not read. Some switches, including Cisco ones, therefore show only the default VLAN.
- **Exclusions**: a device is recognized as excluded in these tables only if the IP neighbor table gives its address.
- **Printers and UPSs**: recognized automatically through their standard objects (Printer-MIB, UPS-MIB). Status, alerts, page counter and supplies, or source, battery, charge and runtime. Many UPSs have only the objects of their vendor and are not recognized this way.
- **Volume**: about 2.4 MB per day locally for a switch with 48 active ports. Beyond about ten, increase `every`.

## Link measurements

Optional, see [examples/links.toml](examples/links.toml). Each `[[links]]` section designates one target. The calculation is described in [docs/measurements.md](docs/measurements.md).

| Key | Required | Rule |
|---|---|---|
| `name` | yes | Unique name, 1 to 32 lowercase letters, digits, `-` or `_` |
| `path` | yes | Expected path: `lan`, `inter_vlan`, `vpn` or `internet`. `lan` requires a target in a declared segment |
| `protocol` | yes | `icmp`, `dns` or `https` |
| `target` | yes | IP address, or `https://` URL without account or parameter |
| `query` | for `dns` | Name to ask for (A record). It must exist |
| `interface` | no | The only interface allowed for this measurement. If absent, the routes of the machine |
| `every` | no | `icmp`: `30s`, minimum `5s`. `dns`: `1m`, minimum `10s`. `https`: `1m`, minimum `30s`. Maximum `1h` |
| `timeout` | no | `icmp`: `2s`, `dns`: `3s`, `https`: `10s`. From `100ms` to `30s`, below `every` |
| `hours` | no | Period of the day, for example `"07:30-19:00"`. Multiples of 5 min, at least 15 min. `"22:00-06:00"` goes past midnight and belongs to the day when it begins. If absent, all day |
| `days` | no | List among `mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun`. If absent, every day |

- **VPN set up on the machine**: fill in `interface`. If the tunnel goes down, the measurement is reported as impossible instead of going through the Internet. If the VPN is set up by the box or the firewall, the probe cannot check the actual path.
- **Refused destinations**: loopback, multicast, broadcast address of a segment, `inventory.exclusions` and Tailscale addresses. An HTTPS name is checked again on each resolution.
- **HTTPS**: certificate validated with the authorities of the system. An internal authority must therefore be installed there. Redirects and proxies are not followed, and the content is not read.
- **Outside `hours` and `days`**, nothing is sent to the target, and a failure is not seen. The link is reported as `disabled`, which is not a problem.
- **Sent to the API**: one result per hour and per link as long as its verdict does not change, and at once when it does. The results of 5 min stay on the probe for 7 days.
- **`probe status`** shows the last period of each link. A failing target does not change the exit code: the probe works, and that is its result. A measurement that cannot be sent gives code 4.

## Throughput

Optional and **disabled by default**, see [examples/throughput.toml](examples/throughput.toml). From time to time, the probe downloads a file that you host. Each test uses the customer's link: choose the limits accordingly. The calculation is described in [docs/measurements.md](docs/measurements.md#observed-application-throughput).

| Key | Required | Rule |
|---|---|---|
| `name`, `path`, `interface` | as in `[[links]]` | Same rules as link measurements |
| `target` | yes | `https://` URL without account or parameter. Never the ingestion API nor a Tailscale address |
| `every` | no | Duration from `1h` to `168h`, default `24h` |
| `max_megabytes` | no | From 1 to 1000 (millions of bytes) per test, default 50 |
| `max_duration` | no | Duration from `1s` to `1m`, default `10s` |
| `hours`, `days` | no | When a test may begin, as in `[[links]]` |

- **At most four targets, one test at a time.** `probe diagnostics` shows the maximum volume per day.
- **First test** between 5 min and 1 h 05 after the start, at a random time. A restart does not bring the next test forward.
- **With `hours` or `days`**, a test due outside waits for the next opening, then a random time of up to one hour, within the period. A test begun just before the end may go past it by `max_duration`.
- **File**: at least `max_megabytes`, on a server you control and that preferably supports ranges (`Range`).
- **During a test**, the response times of the links may increase: this is the effect of the download.
- **Slow link**: the test stops at `max_duration`. At 10 Mbit/s, it receives about 12 MB in 10 s.

## Sending results

`mode = "sync"` and the `[sync]` section, see [examples/sync.toml](examples/sync.toml). Enrollment in the private network is described in [docs/tailnet.md](docs/tailnet.md). If the API is unreachable, everything stays in the queue and `probe status` reports the fault with code 4: nothing is ever sent around the private network. The queue is bounded, see "Retention".

| Key | Required | Rule |
|---|---|---|
| `sync.host` | yes | Full name of the API, without `https://` or port |
| `sync.customer`, `sync.site` | yes | Slugs declared in the API: lowercase letters, digits and hyphens, 63 characters at most |
| `sync.client_cert`, `sync.client_key` | no | Certificate specific to the probe and its key, in PEM format |
| `sync.token_file` | no, excludes the certificate | File containing a token specific to the probe, 16 to 4096 characters |
| `sync.ca_file` | no | Authority of the API. If absent, those of the system |

- **Installation**: `probe install` asks for `host`, `customer` and `site` if the file lacks them, or takes them from `--api`, `--customer` and `--site`. It writes them to the installed configuration only.
- **Access**: the API recognizes a probe by its Tailscale identity. The certificate and the token are only for an API that asks for one.
- **Secrets**: never in the TOML. Key and token files must be in mode 0600. systemd credentials are accepted. `check-config` checks the paths, not the files, which are read again on each send: a renewal requires no restart.
- **Pace**: every 5 min, at a moment specific to each probe, except right after the enrollment. During a failure, attempts are spaced out up to about one hour. Details are in [docs/ingestion.md](docs/ingestion.md).
- **Public address**: the probe asks the Tailscale relays for it just before sending, and declares it to the API. It is neither stored nor logged on the probe. Unknown if the site blocks UDP: the rest is sent all the same.
- **Shutdown**: the last health state stays in the queue and is sent on the next start.

## Local state

The `storage.state_dir` directory contains `probe.db` (SQLite in WAL mode, with `probe.db-wal` and `probe.db-shm`) and `probe.lock`.

- The directory is created in mode 0700 and the files in 0600. An existing directory accessible to other accounts is refused, without any change.
- Only one instance can write at a time. The kernel releases the lock if the process dies.
- The UUID of the probe is created only once. Never copy this directory from one probe to another.
- A database written by a newer version is refused. A rollback may therefore require restoring the backup of the database.
- Do not copy `probe.db` alone while the probe is running: the last writes may be in the WAL.
- A power cut may lose the very last writes, without corrupting the database (`synchronous=NORMAL`, chosen to spare SD cards).
- **Clock not set yet at boot**: a machine without a battery-backed clock, like most Raspberry Pi, starts with the time of its last stop. If the service starts less than 10 min after the machine, it listens normally but keeps the devices seen in memory until the time is set, 5 min at most, then writes them with corrected dates. With `systemd-timesyncd`, this ends as soon as the time is set. With another time service, a clock that was already right is not recognized, and the wait lasts 5 min. Offline, they are then written with the dates of the machine, possibly wrong. A power cut during this wait loses what it held.

The `outbox` table contains what is waiting to be sent. In `local` mode, it stays empty: nothing would drain it. Enabling sync later will first send a full inventory.

## Retention

The size of the state directory is bounded by `storage.max_megabytes`, of which 16 MB are reserved for the SQLite log and the Tailscale state. SQLite itself refuses to go beyond. The file does not shrink after a purge: the freed space is reused.

**In normal times**, an hourly purge erases:

- local measurements and events rejected by the API, after 7 days;
- old values of a name, service or address replaced for more than 7 days;
- a private MAC replaced by another one on the same device, after 14 days;
- devices absent for 30 days, or 14 days if they are known only by private MAC addresses, only if the probe really listened for 5 of the last 7 days. If they come back, they are new. A computer still present in the directory is not forgotten.

An event waiting to be sent never expires.

**If the database exceeds 75% of its limit**, the probe sacrifices in this order, until it is back to 65%:

1. local copies of measurements older than 24 h;
2. the precision of pending measurements older than 24 h, grouped by hour;
3. superseded device states, and health states older than 24 h, except the last 100 clean stops;
4. pending measurements, from the oldest to the most recent;
5. pending device states, then replaced by a full inventory.

Identity events (new device, merge) are never erased before they are acknowledged.

**Above 90%, or if less than 64 MiB remain on the disk**, collection is reduced: only the presence of already known devices is recorded. If the disk is filled by another program, nothing in the queue is sacrificed, because that would not free the disk.

`probe status` shows the space used and the total losses, with code 4 for 24 h after a loss. `health` also sends them to the API.

## Inventory

`probe inventory --json` reads the database without changing it, even while the service is running. It fails with code 1 if the probe has never started.

`probe inventory --table` summarizes it: name, type, vendor, model, IP, MAC and last observation. Recent devices come first, then stale ones, sorted by address. The exact state is only in the JSON. A single IP is shown, preferably IPv4 and not taken over by another device, and a single MAC, the last one seen. Names that are too long are cut and their control characters removed. This format is meant for reading and may change: a script must use `--json`.

- **Matching**: a device is recognized by a strong identifier (for example an AD GUID), otherwise by its MAC address. An IP or a name is never enough. Two known devices are merged only if an observation carrying a strong identifier links them, or if a private MAC visibly replaced another one (next point).
- **`private`**: local MAC address, often random. After rotation, the device appears as new. It is merged with the former entry after 30 min if everything agrees: both known only by private MACs, same precise name and at least two services in common announced by the device, same IPv4 address taken within an hour, former MAC silent since, no contradictory model or system, and no other device with this name. A generic name (`iPhone`, `iPad-2`) is never enough. In doubt both entries stay, and the old one is forgotten after 14 days of absence.
- **`shared`**: network card seen on several devices, for example a docking station. An observation based on the MAC alone goes to the last device identified on it and may therefore be wrongly attributed.
- **`reassigned`**: the IP has since been used by another device. **`conflict`**: used by another one in the same period.
- **`attributes`**: the most reliable value, then the most recent, with source, confidence (`low`, `medium`, `high`), rule and date. Contradictory values are in `conflicts`. An absent attribute is unknown.
- **`type`**: conclusion of the rules, or `unknown` if nothing is conclusive or if two equally reliable clues contradict each other. Details are in `attributes.type`.
- **`state`**, computed at `generated_at`: `recent` (seen on the LAN less than `recent_after` ago), `stale` (seen before, then absent while the probe was really listening for at least `recent_after`), `external` (only mentioned by another source, for example a DHCP assignment), `undetermined` (the probe has not listened enough to conclude: shutdown, unplugged cable, recent restart, or clock set back).
- **`first_seen` and `last_seen`** only concern the LAN. `documented_at` dates the last mention by an external source, which does not prove presence.
- **`roles`**: a device can have several, for example a box that is `dhcp_server` and `ipv6_router`.
- **`services`**: what the device announces, with a few properties useful for classification. A print service does not prove that the device is a printer: a server may share its own.

### What the frames prove

| Frame | Information kept |
|---|---|
| ARP, sender | Presence and IP. An address test (sender `0.0.0.0`) proves only presence |
| DHCP, client | Presence, name, vendor class (`dhcp_vendor_class`), requested options (`dhcp_parameters`). The IP is kept only if the client already uses it as its source |
| DHCP, server | Presence, IP and `dhcp_server` role |
| DHCP, assignment (ACK) | `dhcp_lease` on the client, without presence or used address |
| DHCP, offer or refusal | Nothing about the client |
| NDP, sender | Presence and IPv6 addresses used. An address test (sender `::`) proves only presence |
| NDP, router advertisement | `ipv6_router` role, only if the sender declares itself a default router |
| mDNS, any sender | Presence and IP |
| mDNS, response | Name and services, only if the message links them to the IP address of the sender |
| LLMNR | Presence and IP. Name, only when the sender checks that its own is free: other queries name the machine being looked for |
| NetBIOS, name registration | Presence, IP and machine name. Group and person names are ignored |
| NetBIOS, browser announcement | Name and declared server type (`netbios_server_type`) |
| SSDP, UPnP announcement | Presence, IP, declared device type and software, only if the announced URL points to the sender |
| SSDP, search or departure | Presence and IP |
| LLDP | Presence, name, description, enabled capabilities (`lldp_capabilities`), declared management address (`management_address`), LLDP-MED vendor and model |

A gateway may repeat the mDNS announcements of another segment: they are not attributed to it. Announcements without an address give neither name nor service. URLs, serial numbers and notes contained in announcements are not kept, and no URL is visited. The URL of an SSDP announcement is only compared to the address of the sender, then forgotten.

LLDP normally describes the direct neighbor of the probe. Some unmanaged switches, however, let these frames through: the described device may then be further away. The device is identified by the MAC address of its chassis, if announced, and not by that of the port. The management address is only a declaration: it is not added to the addresses seen on the LAN.

LLMNR, NetBIOS and SSDP are neither encrypted nor authenticated: a machine on the LAN can lie about itself. LLMNR and NetBIOS are often disabled for security, and their absence is normal.

Relayed DHCP messages and 802.1Q tagged frames are ignored: they concern another segment. A unicast DHCP renewal between two other machines is not visible behind a switch. A router that answers ARP for other machines (proxy ARP) appears with their addresses.

### Classification rules

The rules are applied on reading: a new version (`rules_version`) also reclassifies already known devices. Each conclusion keeps the source and date of the fact used.

| Clue | Conclusion | Confidence |
|---|---|---|
| DHCP class `MSFT 5.0`, unless the requested options are known and lack 44, 46 or 47 | Windows OS, without version or type | medium |
| DHCP class `android-dhcp-N` | Android N OS, without type | medium |
| DHCP class `Cisco Systems, Inc. IP Phone …` | IP phone, vendor, model | medium |
| Roles `dhcp_server` and `ipv6_router` together | Router. A firewall behaves the same | low |
| IPP with the `ipp/print` queue | Printer, announced vendor and model | medium |
| Raw print port (`_pdl-datastream`) alone | Printer | low |
| Queue `printers/…` or `classes/…` | `print_server` role, without type or model | medium |
| Apple's DHCP option list | Vendor Apple, without type | low |
| The same with options 95, 44 and 46 | Workstation running macOS | low |
| Apple model in `_airplay`, `_raop` or `_companion-link` | Workstation, smartphone, tablet or IoT, with OS | medium |
| Apple model in `_device-info` | Same, but a NAS can imitate a Mac there | low for a Mac |
| `_googlecast` | IoT and model | medium |
| HomeKit category (`_hap`) | IoT or camera, and model | medium |
| `_matter` | IoT | low |
| NetBIOS announcement of a Windows domain controller | Server, Windows OS, `domain_controller` role | medium |
| NetBIOS announcement of a Windows server | Server, Windows OS | medium |
| SSH banner or HTTP server naming Ubuntu, Debian, Raspbian, FreeBSD or Windows | OS, without type | medium |
| SSH banner of MikroTik or Cisco | Vendor, without type | medium |
| HTTP: `HP HTTP Server; HP …` | Printer, HP, model | low |
| HTTP: server of Hikvision, title `Reolink`, `FRITZ!Box` or `Synology …` | Camera, router or storage, and vendor | low |
| HTTP: title `RouterOS …` | Vendor MikroTik, without type | low |
| SMB: build of Windows | Windows OS and version. Workstation or server only if the build belongs to one of them | medium |
| RDP with NLA | Windows OS, without type | low |
| SNMP: FortiGate, VMware ESXi, Windows or Windows Server product identifier | Firewall, hypervisor, workstation or server | medium |
| SNMP: page counter of a printer, or battery and source of a UPS | Printer, UPS | high |
| SNMP: link layer only | Switch | low |
| Directory: domain controller, or `Windows Server …` OS | Server | high |
| Directory: `Windows 11 …`, `Windows 10 …` and earlier OS | Workstation | high |
| Other NetBIOS announcement from Windows | Windows OS (medium) and workstation | low |
| LLDP, telephone capability | IP phone | medium |
| LLDP, Wi-Fi capability without routing | Access point | medium |
| LLDP, bridge only | Switch, unless the description mentions Linux | low |
| LLDP, router only | Router, unless the description mentions Linux | low |
| UPnP `InternetGatewayDevice`, `Printer`, `DigitalSecurityCamera`, `ZonePlayer` | Router, printer, camera, IoT | low |
| DHCP class or LLDP description `Omada Switch …` | Vendor TP-Link and model, without type | medium |
| UPnP `ZonePlayer` from Sonos software | Vendor Sonos and model | low |
| Name containing the word `iPhone`, `iPad` or `Watch`, with an Apple clue | Vendor Apple; smartphone running iOS, tablet running iPadOS, IoT | low |
| Name `deco-<model>`, with a `udhcp` DHCP client | TP-Link access point and model | low |
| Name `NOVA-<12 hexadecimal digits>` | Tenda access point | low |
| Name `dreame_vacuum_<model>`, `blink-sync-module`, or `Legrand Gateway` with HomeKit | IoT, vendor, model if known | low |
| Name `Blink DHCP` | IoT, vendor Blink | low |
| Name `Reolink` | Camera or its recorder, vendor Reolink | low |
| Name `RTKB<2 letters><9 digits>` | IoT, vendor Mammotion (RTK station of a robot mower) | low |
| Name `Archer_<model>` | Vendor TP-Link and model, without type: router or access point | low |
| Name `<MAC>-mysimplelink`, `ESP_<end of the MAC>` or `WIFIWASHMACHINE-<end of the MAC>`, with the MAC address of the device itself | IoT, without vendor | low |

A name is used to deduce a type only if it is given by the manufacturer, like those in the table, and always with low confidence: anyone can choose the same one. "Apple clue" means Apple's DHCP option list, except the Mac variant, or an `_apple-mobdev2` or `_rdlink` service. A Deco used as a router is classified as an access point if nothing else reveals it. The MAC address prefix is never used: a name that contains the end of the address is only compared with that of the device.

Random names in the form of a UUID, which Apple uses for some services, are ignored.

A HomeKit bridge, or a HomeKit or Matter service announced by a machine that also offers `_smb`, `_ssh` or `_workstation`, gives no type: it is often home automation software on a server.

A NetBIOS announcement that carries the Unix mark comes from Samba, therefore from a NAS, a printer or a server: it gives neither type nor OS. An LLDP device that is both bridge and router may be a layer 3 switch or a firewall: it remains `unknown`. So do UPnP media players and servers, because a PC announces them too.

Without a directory, a Windows PC that does not announce itself through NetBIOS remains `unknown` with the Windows OS: its DHCP request is identical to that of a server. A box without IPv6 has only the `dhcp_server` role.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Runtime or installation failure, for example an output that cannot be written |
| 2 | Usage error: unknown command, option or argument, or missing command |
| 3 | Configuration missing, unreadable or invalid |
| 4 | `status` or `diagnostics` succeeded and reports a problem |

## License

Copyright (C) 2026 Christophe de Reynal

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It is distributed without any warranty. See [LICENSE](LICENSE).

The components compiled into the binaries keep their own licenses, collected in `THIRD-PARTY-LICENSES.txt` in each release archive.
