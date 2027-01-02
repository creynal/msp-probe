# Progress

Phases P00 to P22 are validated. P23 remains to be verified on real hardware, see [qualification.md](qualification.md#open-checks).

The documentation and examples were renamed and translated on 2026-12-30. Older entries use the current names.

## P00 — Initialization (2026-12-27)

**Platform**: Ubuntu 24.04.5 LTS, native AMD64. Go 1.27.5 (official archive), gcc 13.3.0, GNU Make 4.3.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed: gofmt, `go mod verify`, `go mod tidy -diff`, vet (native, Linux AMD64 and ARM64), tests with `CGO_ENABLED=0`, `-race` tests |
| `make -j2 build-linux` | Passed: two static ELF files, x86-64 and ARM aarch64, about 2.4 MB each |
| `probe version` and `probe help` (AMD64) | Code 0 |
| `probe --bogus` and `probe version --bogus` (AMD64) | Rejected, code 2 |
| `strace -f -e trace=network` on `version` and `help` | No network system call |

**Decisions**

- Module `github.com/creynal/msp-probe`, minimum version Go 1.27.0.
- Exit codes 0, 1 and 2, described in the README.
- No external dependency, so no `go.sum` yet.

**Missing tests**

- ARM64 deliverable built but never run. An ARM64 machine is needed.
- Development and tests not run on a Mac.

**Blockers**: none.

## P01 — Strict TOML configuration (2026-12-27)

**Platform**: same as P00.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: two static ELF files, about 4.0 MB (AMD64) and 3.8 MB (ARM64) |
| `probe check-config --config examples/box-only.toml` (AMD64) | Accepted without AD, SNMP or API, code 0 |
| `check-config` with unknown key, forbidden range, invalid duration (AMD64) | Rejected, code 3 |
| `strace -f -e trace=network` on `check-config` | No network system call |

**Decisions**

- `github.com/pelletier/go-toml/v2` v2.4.3: MIT license, no transitive dependency.
- Exit code 3 for an unreadable or invalid configuration.
- `mode = "local"` mandatory and the only accepted value until sync exists.
- Segments limited to RFC 1918 and `fc00::/7`. 100.64.0.0/10 is rejected because Tailscale uses it.
- The keys of future modules are rejected as long as the module does not exist.

**Limits**

- A LAN with public addresses (IPv4 or global IPv6) cannot be declared as a segment.
- go-toml ignores the case of key names: `Mode` is accepted as `mode`.

**Missing tests**: ARM64 deliverable not run, no test on a Mac.

**Blockers**: none.

## P02 — SQLite, migrations and probe state (2026-12-27)

**Platform**: same as P00.

| Command run | Result |
|---|---|
| `make -j2 check build-linux` | Passed, `-race` tests included |
| `go test -count=1 -v ./internal/store` | 9 tests passed: creation, reopening, stable UUID, migration replayed, migration failing then resumed, transaction cancelled (error, cancelled context, panic), second writer refused, damaged or newer database refused |
| `go test -c ./internal/store` with `CGO_ENABLED=0` | Linked successfully for Linux AMD64, Linux ARM64 and macOS ARM64 |

**Decisions**

- `modernc.org/sqlite` v1.64.0 (BSD-3-Clause), dependencies under permissive licenses. UUID v4 from the standard library.
- Schema version in `PRAGMA user_version`, committed in the same transaction as the migration.
- Only the `probe_state` table exists. The others will be created by the phase that uses them.
- `synchronous=NORMAL`. The identity is forced to disk as soon as it is created, before any use.

**Limits**

- No command opens the database yet. The delivered binaries therefore do not include SQLite: their size will increase in P03.
- The backup before an incompatible migration will be added with the first migration of this kind.
- Abrupt stop and power cut not tested: planned in P16 and on Raspberry Pi 4.

**Missing tests**: ARM64 and macOS built but not run.

**Blockers**: none.

## P03 — Observations, matching and JSON inventory (2026-12-27)

**Platform**: same as P00.

| Command run | Result |
|---|---|
| `make -j2 check build-linux` | Passed, `-race` tests included |
| `internal/inventory` tests | Reassigned or duplicate IP, same IP on two segments, private MAC, dual interface, docking station, duplicate name, attribute conflicts, invalid inputs, identical restart |
| `probe inventory --json` (AMD64, synthetic set) | Expected JSON, service open or stopped, no network call according to `strace` |
| Same command, 1,000 synthetic devices (AMD64) | 0.06 s, 20 MB of RSS. 2,000 observations written in 0.87 s in one transaction |
| Size of the deliverables with SQLite | 12.1 MB (AMD64), 11.6 MB (ARM64) |

**Decisions**

- An observation without a MAC or a strong identifier is rejected.
- A merge keeps the oldest device. The other UUID stays in the database with `merged_into`, useful for sync.
- One row per value and per source, with first and last dates. No row per packet.
- Scope of a universal MAC: the site. Scope of a private MAC and of an IP: the segment.

**Limits**

- Docking station: an observation based on the MAC alone is attributed to the last identified device. `shared` indicates it.
- A name that returns to its old value (A, B, then A) is still reported as a conflict.
- A merge cannot be undone.
- Explicit `unknown`, device type and freshness states: P06 and P09.

**Missing tests**: ARM64 and macOS not run. Measurements to be repeated on Raspberry Pi 4.

**Blockers**: none.

## P04 — In-memory ARP and DHCP decoders (2026-12-27)

**Platform**: same as P00. Synthetic frames only.

| Command run | Result |
|---|---|
| `make -j2 check build-linux` | Passed, `-race` tests included |
| `internal/decode` tests | Valid frames, truncated at every possible length, absent or malformed options, device with a fixed IP, offer, refusal and assignment. Coverage 93.8% |
| `go test -run '^$' -fuzz '^FuzzFrame$' -fuzztime 25s ./internal/decode` | 208,988 runs, no failure |

**Decisions**

- Decoders written with the standard library, without any added dependency.
- A DHCP assignment is documentary information (`dhcp_lease`), never a presence. An offer is not recorded.
- Vendor class and requested options are kept as they are. The P06 rules will deduce the OS from them.
- An inconsistent frame is rejected as a whole, for example an ARP sender different from the Ethernet sender.

**Limits**

- Relayed messages, 802.1Q frames and fragmented DHCP ignored.
- IP and UDP checksums not verified.
- Proxy ARP: the relayed addresses are attributed to the router.
- The duration of the lease is not kept.
- A device behind a Wi-Fi repeater that rewrites the Ethernet sender without rewriting ARP is rejected, therefore invisible through ARP. To be observed in the lab in P07.

**Missing tests**: real frames (P07), ARM64 and macOS not run.

**Blockers**: none.

## P05 — Passive mDNS/DNS-SD and NDP (2026-12-27)

**Platform**: same as P00. Synthetic frames only.

| Command run | Result |
|---|---|
| `make -j2 check build-linux` | Passed, `-race` tests included |
| `internal/decode` tests | Printer, printers shared by a server, IPv6 mobile with a private MAC, malformed names, malicious DNS compression, size limits, truncation at every length. Coverage 93.8% |
| `FuzzFrame` fuzzing, 20 s | 185,512 runs, no failure |
| `FuzzPayloads` fuzzing, 20 s | 218,593 runs, no failure |

**Decisions**

- Internal DNS parser: DNS-SD names contain dots, which common libraries do not distinguish from separators. Limits: 256 records per message, 255 bytes per name.
- Name and services attributed only if an address record matches the source IP.
- `device_services` table added (migration 3). Roles become a list, because a box has several.
- Properties kept: `ty`, `usb_mfg`, `usb_mdl`, `rp`, `model`, `md`.

**Limits**

- An mDNS response without an address record gives only presence.
- Unicast mDNS, IPv6 extension headers and fragments ignored.
- Temporary IPv6 addresses accumulate until the purge planned in P16.
- ICMPv6 checksum not verified.

**Missing tests**: real frames (P07), ARM64 and macOS not run.

**Blockers**: none.

## P06 — Classification, freshness and "box only" replay (2026-12-27)

**Platform**: same as P00. Synthetic frames only.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: 12.2 MB (AMD64), 11.7 MB (ARM64) |
| `TestBoxReplay` (`cmd/probe`) | 19 frames replayed up to the CLI with a restart in the middle: 9 devices, JSON identical to the reference. Second replay without effect |
| `internal/inventory` tests | 27 rule cases, contradictory clues, freshness thresholds. Coverage 91.7% |
| `FuzzFrame` then `FuzzPayloads` fuzzing, 20 s each, in parallel | 52,323 and 32,553 runs, no failure |

**Result on the reference set**: 4 types found (box, printer, IP phone, Mac), 5 expected `unknown` (Windows PC, Android mobile, print server, unknown equipment, silent device). No wrong type.

**Decisions**

- Rules applied on reading, nothing deduced is stored. `rules_version` identifies the version of the rules.
- A Windows PC remains `unknown` with the Windows OS: its DHCP class is also that of servers.
- Two equally reliable types give `unknown`, with both clues kept.
- Correction of P05: a router advertisement with zero lifetime no longer gives the `ipv6_router` role.

**Limits**

- `dhcp_parameters` is not used yet: known lists must be verified on real frames (P07).
- Vendor not deduced from the MAC prefix: no embedded table.
- Rules exist only for a few families. The other types will come only from new rules or managed sources.
- `state` does not take a stopped probe into account: after an interruption, devices become `stale`. To be handled in P09.

**Missing tests**: real frames (P07), ARM64 and macOS not run. The demonstration on a Mac planned by the P06 milestone therefore remains to be done.

**Blockers**: none.

## P07 — Linux capture and `probe run` (2026-12-27)

**Platform**: same as P00, kernel 6.8.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: 12.8 MB (AMD64), 12.2 MB (ARM64) |
| `go build ./internal/capture` for macOS AMD64 and ARM64 | Passed, "capture unavailable" adapter |
| `internal/collect` tests, 30 repetitions with `-race` | Passed: grouping, interface recovery, failed write, losses, shutdown. Coverage 97.8% |
| `internal/capture` tests | Filter run in memory: 19 reference frames accepted, foreign traffic discarded |
| `probe run` without `CAP_NET_RAW` (AMD64) | Explicit refusal, code 1 |
| `sudo scripts/lab-p07.sh` (AMD64, isolated network namespaces) | Passed, 13 checks of 13: non-root account with `CAP_NET_RAW` only, 9 devices matching the reference, other interface and tagged VLAN invisible, recovery within 5 s after a cut, clean shutdown, no frame sent |
| Memory during this lab | 9.0 MB of RSS, 20 frames received, no loss. Not representative of a real site |

**Decisions**

- `golang.org/x/net/bpf` v0.65.0 and `golang.org/x/sys` v0.51.0 (BSD-3-Clause): assembly of the filter, testable in memory, and AF_PACKET calls.
- Reception of all multicast rather than promiscuous mode: NDP solicitations use one address per target.
- VLAN tags are tested in the kernel, which removes them from the frame before delivering it.
- A new fact is written within 10 s, a known fact is confirmed at most every 5 min, to spare SD cards.

**Limits**

- Behind a switch that filters IPv6 multicast (MLD snooping), part of NDP and mDNS may be missing.
- Counters are visible only in the log. Health state and `status`: P09.
- Receiving all multicast may be expensive with an IPTV stream on the LAN: to be measured on Raspberry Pi 4.

**Missing tests**: ARM64. Physical LAN: see the trial of 2026-12-28 below.

**Blockers**: none. Root labs are run by the user.

## P08 — ARP checks and reverse DNS (2026-12-27)

**Platform**: same as P07.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: 13.5 MB (AMD64), 12.8 MB (ARM64) |
| `internal/collect` tests with a simulator, `-race` | Passed: 236 addresses per discovery on a `/24` with 17 exclusions, budget per second, hostile targets refused, DNS failure limited to 3 questions per period, forged DNS answers ignored. Coverage 94% |
| `labtool audit` on 8 synthetic recordings | The correct recording is accepted, the 7 faulty ones are rejected |
| `sudo scripts/lab-p07.sh` (reorganized scripts, AMD64) | Passed, 13 checks of 13 |
| `sudo scripts/lab-p08.sh` (AMD64, isolated network namespaces) | Passed, 14 checks of 14: silent devices discovered, named and checked again, exclusion and out-of-scope address never queried, DNS failure without effect on listening |
| Traffic sent during this lab, kernel included | 236 addresses, 239 ARP requests, at most 21 per second for a cap of 20, 9 DNS queries |

**Decisions**

- ARP rather than ICMP: stays on the segment, works despite a Windows firewall, requires only `CAP_NET_RAW`.
- The scope check is in the only place that sends. The addresses of known devices come from the network and are therefore not trusted.
- Explicit DNS server with a private address: querying a public resolver would disclose internal addresses.
- No dependency added: `dnsmessage` is part of `golang.org/x/net`.

**Limits**

- IPv6 not actively checked.
- The ARP cap may be exceeded by one request over a sliding second, not counting kernel resolutions.
- A restart triggers a discovery after 30 s.
- Proxy ARP: the relayed addresses are attributed to the router or repeater.

**Missing tests**: active checks on a physical LAN (only passive listening was tried there), opinion of the security team on the EDR effect, ARM64.

**Blockers**: none. Root labs are run by the user.

## Passive trial on a physical LAN (2026-12-28)

**Platform**: Ubuntu 24.04.5 AMD64, physical machine, kernel 6.8, 1 Gbit/s Ethernet. LAN with an Internet box, authorized by its owner. Command: `sudo scripts/lan-passive.sh <interface> <segment> 60`. No ARP check, no DNS.

| Measurement | Result over 1 h |
|---|---|
| Frames kept by the filter | 12,891, none rejected by the decoders, none lost |
| Devices | 37, of which 13 named and 5 private MACs. No IP conflict |
| Cross-check | 37 of the 39 MACs in the neighbor table of the server |
| Types | 4 found (router, workstation, 2 IoT), 33 `unknown`. Accuracy to be confirmed by the owner |
| Processor | 0.3% of an AMD64 core |
| Memory | 14.4 MB at the end of listening, 15.1 MB at most |
| Disk writes | 5.3 MB, or about 130 MB per day at this pace |

**Lessons**

- Satisfactory passive detection. The neighbor table may contain old entries: it does not give the actual number of devices.
- Classification to be extended: most devices show themselves only through ARP. `_hap` and `_matter` are announced but not used.
- Real DHCP option lists collected, useful for an Apple rule: `1,121,3,6,15,108,114,119,162,252`, and the same followed by `95,44,46`.

**Limits**: a single hour, a single site, AMD64. Replaces neither the 24 h measurement on Raspberry Pi 4 nor acceptance testing.

## P09 — Presence, health and `status` (2026-12-28)

**Platform**: Ubuntu 24.04.5 AMD64, kernel 6.8.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: 13.5 MB (AMD64), 12.9 MB (ARM64) |
| Tests with a simulated clock | Passed: a single novelty event (restart, long absence, merge, cancelled transaction), heartbeat, listening periods, outdated sources, abrupt stop, unplugged cable, clock going back |
| `internal/collect` tests, 20 repetitions with `-race` | Passed |
| Migration of a copy of the LAN trial database | Passed: 37 devices kept, `undetermined` and not `stale` |
| `sudo scripts/lab-p07.sh` and `lab-p08.sh`, replayed (AMD64) | Passed, 13 checks of 13 and 14 of 14 |
| `sudo scripts/lab-p09.sh` (AMD64, isolated network namespaces) | Passed, 11 checks of 11: unplugged cable reported without any `stale` device, then only the device that is really absent becomes so. No duplicate event, no frame sent |

**Decisions**

- `stale` requires listening proven by frames received since the last sighting, on each segment of the device. Corrects the limit noted in P06.
- Health, observations and events are written in the same transaction (migration 4).
- The novelty event is created on first presence, not on first mention: an AD import will not create thousands of "new" devices.
- Exit code 4 for a degraded state.

**Limits**

- A segment whose interface is no longer listened to leaves its devices `undetermined`.
- The heartbeat adds at most one write per minute.
- Coverage is deduced from the devices seen: a truly empty segment is `invisible`.
- Sync and queue size: not applicable until P12.

**Missing tests**: ARM64.

**Blockers**: none. Root labs are run by the user.

## Additional batch — HomeKit, Matter and Apple rules (2026-12-28)

**Platform**: same as P09. `rules_version` becomes 2.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `TestClassification` | 46 cases passed, including home automation software, bridges and similar DHCP lists that must conclude nothing |
| "Box only" replay | Only `rules_version` changes |
| Rules applied to a copy of the LAN trial database | `unknown` devices: from 33 to 32 of 37. Known vendor: from 3 to 5. No type conflict |

**Decisions**

- Apple's DHCP list collected from real frames: it also comes from an Apple device classified as IoT, so it proves only the vendor. The Mac variant gives a workstation running macOS, with low confidence.
- HomeKit categories verified in the public code of HAP-NodeJS, `rpMd` and `am` keys in the pyatv documentation.
- A HomeKit bridge or a machine that also offers `_smb`, `_ssh` or `_workstation` gives no type.

**Limits**

- The HomeKit category was not kept during the LAN trial: the effect of this rule remains to be measured on new listening.
- Most unknown devices show themselves only through ARP: no passive rule can type them. Progress will come from P17, from P19 to P21 and from longer listening to DHCP requests.

## P10 — Calculation of measurements and aggregates (2026-12-28)

**Platform**: same as P09. Pure calculation, neither network nor Linux required.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed |
| `internal/measure` tests, 5 repetitions with `-race` | Passed: known series, partial and total losses, nothing sent, incomplete window, blocked process, daylight saving changes, clock moved forward or back, late answer. Coverage 98.2% |

**Decisions**

- Conventions described in `docs/measurements.md`: windows aligned on UTC, nearest-rank p95, variation between successive valid answers.
- Fixed schedule: the number of planned measurements is known even if the probe was blocked.
- Clock jump detected by comparing the time with a monotonic clock. No missing measurement is invented.

**Limits**

- Nothing is measured or recorded yet: `link_metrics` table, target configuration and sending in P11.
- With one measurement every 30 s, the p95 of a window equals its maximum.

**Missing tests**: ARM64 and macOS not run.

**Blockers**: none.

## P11 — ICMP, DNS and HTTPS measurements (2026-12-28)

**Platform**: same as P09.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: 18.4 MB (AMD64), 17.3 MB (ARM64), about 5 MB more because of the HTTPS client |
| DNS and HTTPS tests on the loopback | Passed: success, timeout, unknown certificate or for another name, closed port, redirect not followed, excessive response, proxy ignored, forbidden destination, missing interface |
| Scheduling tests with a simulated clock | Passed: blocked, silent or refused target without effect on the others, shutdown during a measurement, clock jump |
| `internal/measure` (20 repetitions) and `internal/collect` (10) tests with `-race` | Passed, after correcting two defects they revealed: timeout sometimes classified as `protocol`, and measurement of the very first instant counted without being made |
| `sudo scripts/lab-p08.sh` and `lab-p09.sh`, replayed (AMD64) | Passed, 14 checks of 14 and 11 of 11 |
| `sudo scripts/lab-p11.sh`, first pass (AMD64) | **Failed, 29 checks of 30**: ICMP, ICMPv6, DNS, HTTPS and absence of VPN fallback passed. An address absent from the LAN gives `timeout` instead of `unreachable`. Cause: loopback down in the simulated network namespace, therefore a lab defect |
| `sudo scripts/lab-p11.sh`, loopback up (AMD64) | Passed, 30 checks of 30, without any change to the probe |

**Decisions**

- `interface` is enforced by the kernel (`SO_BINDTODEVICE`, possible with `CAP_NET_RAW`): no fallback through another path.
- A route is checked before sending, without sending anything, to tell a local problem from an answer of the network.
- A failing target does not degrade `probe status`. A measurement that cannot be sent does.
- Aggregates written through the same path and in the same transaction as the inventory (migration 5). Kept in memory if the database is unavailable, up to 1,500, losses counted.

**Limits**

- `link_metrics` is not purged yet: P16.
- A VPN set up by the box cannot be told apart from the Internet path.

**Missing tests**: ARM64, measurements to real targets.

**Blockers**: none. Root labs are run by the user.

## P12 — Transactional queue and ingestion contract (2026-12-28)

**Platform**: same as P09. Neither network nor root required.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: 18.6 MB (AMD64), 17.5 MB (ARM64) |
| Migration of a copy of the LAN trial database | Passed, 37 devices kept |
| `internal/outbox` tests | Passed: copy of the files before and after commit, cancelled transaction, order, replay, same identifier after a restart, partial acknowledgment, inconsistent response, rejected event isolated, fragmented inventory, restored database |
| Convergence, 4 random sequences | Passed: despite losses, duplicates and disorder, the reference receiver ends up with the local inventory and each novelty is announced only once |
| Deliberate mutations of the code | Detected: order ignored, incomplete snapshot treated as complete, merge forgotten, stream not renewed, neighbors not read again |
| JSON examples of `docs/ingestion.md` | Strictly decoded and identical to what the code produces |
| One-off measurement, 1,000 devices (AMD64) | Full scan: 0.1 s every 5 min. One observation: 7 ms. Confirmation of all 1,000: 0.46 s. Full inventory: 10 pages, 512 KB, 35 KB compressed (very regular synthetic data) |

**Decisions**

- Each change sends the full state of the device, not a difference: a lost or late message corrupts nothing.
- `last_seen` is not sent on each confirmation. The API receives state changes (`recent`, `stale`…), then all dates once a day.
- A single full inventory pending at a time.
- Service instance names not sent: they often contain a person's name. The name of the device is.
- Stream identifier renewed if the database is restored from a backup.
- Queue not fed in `local` mode.

**Limits**

- `run` does not feed the queue yet, for lack of a sync mode: configuration and client in P13. Feeding is validated by the tests, not yet by a real service.
- Queue not bounded and rejected events kept: P16.
- The contract is a proposal, to be reviewed with the team that develops the API.

**Missing tests**: ARM64, duration on Raspberry Pi with 1,000 devices.

**Blockers**: none.

## P13 — HTTPS client and fake test server (2026-12-28)

**Platform**: same as P09. Neither network nor root required: the fake server is reached through in-memory channels, in simulated time.

| Command run | Result |
|---|---|
| `make -j4 check` | Passed, `-race` tests included. They revealed data races in the test bench, corrected; none in the probe |
| `make -j2 build-linux` | Passed: 19.2 MB (AMD64), 18.1 MB (ARM64) |
| `internal/syncer` tests | Passed, coverage 92% |
| 23 failures, one by one | Passed: 400, 429, 500, 503, 204, redirect, cut before and after reception, silence, endless, excessive, truncated or inconsistent response, command, event never sent. Nothing is erased and the same identifiers are sent again |
| 401 and 403 | A single attempt in 5 h, another after 6 h, recovery within 5 min after the token changes |
| One-week failure, simulated | Delays from 30 s to one hour, a single log line, full recovery |
| Certificates | Passed: client certificate accepted, certificate from another authority refused (sometimes reported as a simple disconnection), API with another authority or name refused before anything is sent |
| Full service (`observe`) with the "box only" frames | Passed: without a transport, fault reported and data kept. With a transport, the 9 devices reach the receiver |
| 9 deliberate mutations of the code | Detected. One was not at first (size limit of the response): test corrected |

**Decisions**

- The client receives its transport from outside and gives it the name of the API without resolving it. `run` provides a transport that always fails, until P14. No fallback.
- Two possible authentications, client certificate or token, until the API team chooses.
- After a partial acknowledgment, the probe waits for the next periodic send.
- An event refused alone by a `413` is isolated, one per attempt, so that a badly configured API does not empty the queue.
- `409`: new stream, then full inventory.

**Limits**

- `mode = "sync"` is accepted but sends nothing before P14, and the queue is not bounded before P16: do not enable it at a customer site.
- The last health state, written on shutdown, is sent only on the next start.
- Client never tried against a real API or across a real network.

**Missing tests**: ARM64, duration on Raspberry Pi with 1,000 devices.

**Blockers**: none for P13. P14 requires a real test tailnet.

## P14 — Private transport and enrollment (2026-12-28)

**Platform**: same as P09. Tests with a local coordination server, relay and Tailscale nodes, on the loopback. Then a trial in a real tailnet reserved for tests, with the proposed policy.

| Command run | Result |
|---|---|
| `make fmt-check mod-check vet` | Passed |
| `make test` and `make test-race` | Passed |
| `make build-linux` | Passed: 25.4 MB (AMD64), 23.7 MB (ARM64), debug symbols removed. Build tags verified in both deliverables |
| `internal/tailnet` tests | Passed: without a key nothing is sent, enrollment, key deleted, same address after a restart, revocation while stopped and while running, new key, refused key, OAuth key or key readable by others refused before any contact, identity without a tag refused |
| Nothing leaves the tunnel | Passed: local, public or non-tailnet addresses refused |
| Incoming connections, permissive local policy | Refused, from the API and from another probe |
| 2 deliberate mutations of the code | Detected: incoming protection removed, and `tsnet.Dial` used directly, which did open a connection outside the tunnel |
| Rehearsal of `labtool tailnet` with the local server | Enrollment, HTTPS ingestion, restart and revocation passed. The 5 policy checks fail, as expected: this server allows everything |
| `scripts/lab-p14.sh`, real tailnet, run by the user (AMD64) | 14 checks of 14: enrollment and HTTPS ingestion, keys deleted, restart without a key, probes invisible to each other, port 80 of the API and API → probe connections refused by the policy alone, revoked probe refused and reported, the other probe still working |
| Measured cost of tsnet (AMD64, local server) | Memory: 20 MB before, 28 MB connected, 30 MB after 45 s. Processor: 60 ms for 45 s of waiting |

**Decisions**

- `tailscale.com` v1.106.8 (3-clause BSD license). Go 1.27.4 at minimum.
- `tsnet.Dial` is not used: it goes through the network of the machine for an address outside the tailnet. The probe looks for the API among the tailnet machines and connects through the internal network stack.
- Logs to Tailscale, UPnP, commands of the coordination server, Serve, SSH and routes removed at build time. The `Makefile` verifies the tags of the deliverable.
- Enrollment key in `<state_dir>/enroll.key`, deleted after success. No configuration option.
- Only the `tag:probe` tag is accepted: a key without a tag would give the rights of a person.
- Policy proposed in `docs/tailscale-policy.hujson`, never applied automatically.

**Missing tests**

- ARM64, cost on Raspberry Pi, memory over 24 h.
- Full `probe run` with real capture and real transport at the same time.

**Blockers**: none.

## P15 — systemd installation, diagnostics and RMM (2026-12-28)

**Platform**: development same as P09. Validation in a disposable Debian 13 VM (systemd 257, kernel 6.12), without access to the LAN or the Internet, processor emulated by QEMU 8.2.2.

| Command run | Result |
|---|---|
| `make fmt-check mod-check vet`, `make -j2 test test-race` | Passed |
| `make -j2 build-linux` | Passed |
| `scripts/lab-p15.sh amd64` | All checks passed |
| Installation | Double installation without effect or disruption of the service. Refused without root |
| Service isolation | `probe` account, `CAP_NET_RAW` as the only capability, `NoNewPrivileges` and seccomp active, no TCP port listening, tsnet included. `systemd-analyze security`: 1.9 |
| Restarts | After `SIGKILL` and after an OS reboot: service restarted, same UUID, clean shutdown |
| Upgrade from P11 (older schema) | UUID and devices kept. Wrong checksum and wrong architecture refused without stopping the service. Defective version: automatic rollback |
| Rollback to P11 | Database unreadable by the old version, backup restored, same UUID |
| `sync` mode without a private network | Service running, fault reported, secrets absent from the log and the diagnostics |
| Memory in `sync` mode, without a private network (AMD64) | 36 MB |

**Decisions**

- `probe install` sets up account, files and unit, but does not start the service: the RMM chooses the moment.
- Upgrade and rollback in `deploy/probe-rmm.sh`, outside the binary. Two backups kept.
- A degraded state does not cancel an upgrade. Only the absence of a heartbeat does.
- Procedure in `docs/operations.md`.

**Missing tests**

- Ubuntu, Raspberry Pi OS and older systemd: only Debian 13 was tried.
- `scripts/lab-p15.sh arm64`: first attempt failed, the emulated OS had not finished booting after 15 min. No check of the probe was run. Timeout raised to one hour, to be run again. Real ARM64 machine and non-emulated processor: to be done.
- Preservation of the Tailscale identity during an upgrade: the directory is backed up, but the trial used no enrolled node.
- RMM archive, published checksums and signature: P23.

**Blockers**: none.

## P16 — Retention, saturation and recovery (2026-12-28)

**Platform**: same as P15, emulated Debian 13 VM included.

| Command run | Result |
|---|---|
| One week without the API, 10 links | No loss. 21 MB on disk, drained in 49 batches, at the real pace of 5 min |
| Reduced quota: 4 MB database, one week without the API | Quota respected, log included. All novelties received afterwards. Measurements received + lost = measurements produced. API inventory identical to the local inventory |
| Extreme quota and influx of 3,000 devices | Collection reduced, refusals counted one by one, known devices still present, inventory reconciled once space is back |
| `SIGKILL` of a process that writes and purges, 12 times | Database intact, stable UUID, no device without an event, numbers never reused |
| `scripts/lab-p15.sh amd64 p16` | 16 checks of 16. Disk really full (0 bytes free): service never stopped, fault reported, recovery by itself, database intact. VM killed during activity: service restarted, same UUID, database intact, devices kept |
| `scripts/lab-p15.sh amd64`, replayed with the new migration | 48 checks of 48, including the read-only file system checked as root |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Passed |

**Defects found by these trials, corrected**

- A write that reached the cap failed endlessly, because the purge waited for its success.
- An erased hourly measurement counted as a single lost period instead of twelve.
- `probe-rmm.sh` could miss a heartbeat: `grep -q` combined with `pipefail`.

**Decisions**

- Cap enforced by SQLite (`max_page_count`), with 16 MB reserved for the log and Tailscale. Thresholds at 75% and 90%.
- `device_new` and `device_merged` events never sacrificed. Order of the sacrifices in the README.
- Disk filled by another program: collection reduced, but nothing erased from the queue.
- A device absent for 30 days is forgotten, only if the probe listened for 5 of the last 7 days.
- Contract: `merged` in `link_window` and `storage` in `health`, added without changing the version. To be confirmed with the API team.

**Missing tests**

- Real power cut and SD card wear on Raspberry Pi. Killing the VM loses its in-memory writes, but does not reproduce an SD card.
- Recovery after a failure with the real Tailscale transport.
- A corrupted database is not repaired automatically: restore a backup.

**Blockers**: none.

## P17 — Passive LLMNR, NetBIOS, SSDP and LLDP (2026-12-28)

**Platform**: same as P16. The real capture ran in the emulated Debian 13 AMD64 VM (Linux 6.12), between two isolated network namespaces.

| Command run | Result |
|---|---|
| Replay per protocol: `go test ./cmd/probe -run Replay` | 11 `testdata/neighborhood` frames, 8 conforming devices. "Box only" scenario unchanged, except `rules_version` |
| Malformed inputs: `go test ./internal/decode` | Messages truncated at each byte, repeated headers, wrong lengths, control characters: rejected or reduced to presence |
| `FuzzFrame` and `FuzzPayloads`, 45 s each | About 200,000 runs each, no defect |
| 30 defects deliberately introduced in a copy | All detected, after correcting a test that was too weak |
| `scripts/lab-p15.sh amd64 p17`: P07 replayed | Passed, 9 conforming devices, no frame sent |
| The same: P17 | 9 checks of 9. The probe had an address and direct access to the trapped URL: no frame sent. A control confirms that a visit would have been seen |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Passed |

**Defect found by these trials, corrected**: an overlong LLDP description exceeded its limit by a few bytes.

**Decisions**

- Classification rules at version 3. Tables of evidence and rules in the README.
- An LLMNR or NetBIOS query names the machine being looked for: it never gives the sender a name, except when it checks or registers its own.
- The SSDP URL is used only to verify that the announcement concerns the sender. It is neither kept nor visited.
- A NetBIOS announcement from Samba gives neither type nor OS.
- LLDP: device identified by the MAC of its chassis. The management address remains a declaration. Serial and inventory numbers ignored.
- The new attributes go to the API in the existing `attributes` field, and UPnP types in `services` in the form `upnp:Type`. To be reported to the API team.

**Limits and missing tests**

- Synthetic frames only: no real switch, phone or Windows PC observed with these protocols.
- LLMNR and NetBIOS are often disabled on recent or hardened workstations.
- A switch that filters multicast (IGMP snooping) may hide SSDP and LLMNR: the probe does not join the groups, because that would send frames.
- Unicast answers to LLMNR and SSDP invisible, and not sought.
- ARM64: build only.

**Blockers**: none.

## P18 — Optional AD enrichment (2026-12-28)

**Platform**: same as P17. Test directory: real Samba AD 4.22 domain controller in the emulated Debian 13 AMD64 VM, without access to the LAN or the Internet.

| Command run | Result |
|---|---|
| `scripts/lab-p15.sh amd64 p18` | 21 checks of 21, detailed below |
| Refused certificate | Unknown authority: connection refused, no authentication received by the controller |
| Refused account | Reported, a single attempt counted by the controller in 75 s |
| Paging | 704 computers read of 706: the disabled account and the one never joined are left out |
| Old data | An old PC never seen remains `external`, without presence or novelty event |
| Matching | PC linked to its account. A NAS with the same name as an account, but at another address, remains separate |
| Destinations | The controller only, ports 636 and 53. Neither secret nor device name in the log |
| Memory of the probe | 34 MB at peak with 712 devices |
| `go test ./internal/directory` | Fake LDAPS server: 17 different failures. Simulated clock: account refused for 25 h, directory and DNS failures, docking station |
| 26 defects deliberately introduced in a copy | All detected, after strengthening two tests |
| "Box only" and "neighborhood" scenarios | Unchanged, except `rules_version` |
| `make fmt-check mod-check vet`, `make -j2 build-linux` | Passed |
| `make -j2 test test-race` | Passed, except a data race in the `internal/directory` test. After correcting the test, this package passes three times with `-race`. The others were not run again |

**Defects found by these trials, corrected**

- A shared card (docking station) went back to the wrong laptop because of a name announced before the change.
- An empty answer from the directory would have reconfirmed the old list.

**Decisions**

- Dependency added: `go-ldap/ldap/v3` 3.4.15 and `asn1-ber` 1.5.8 (MIT), with `go-ntlmssp` (MIT) as an indirect dependency.
- Matching only if the name announced by the device and the DNS of the domain agree. Otherwise, two separate entries.
- All enabled computers under `base_dn` enter the inventory, 5000 at most. On a multi-site domain, restrict `base_dn` to the site.
- Refused account: no new attempt for 24 h, unless the file changes or the service restarts.
- A computer removed from the directory is forgotten after 30 days, if the directory remained readable.
- Strong identifier `ad_object_guid`. Classification rules at version 4.

**Limits and missing tests**

- No trial with a real Windows Server controller.
- Prolonged directory failure verified with a simulated clock. In the VM, only the continuity of the inventory and of listening after the controller stops is verified.
- A single configurable controller, without failover to a second one.
- A PC that does not announce its name, or is absent from the DNS of the domain, appears twice.
- ARM64: build only.

**Blockers**: none.

## P19 — SNMP identity and interfaces (2026-12-28)

**Platform**: same as P18. Test agents: Go simulator, and real Net-SNMP 5.9.4 agent, on the loopback then in the emulated Debian 13 AMD64 VM, without access to the LAN.

| Command run | Result |
|---|---|
| `scripts/lab-p15.sh amd64 p19` | 19 checks of 19 with Net-SNMP and the probe under a non-root account |
| SNMPv3 | Read with `sha`/`aes`, `sha256`/`aes` and `sha512`/`aes256` (`TestNetSNMP`, `PROBE_LAB_SNMPD` to be set) |
| SNMPv2c | Rejected without an explicit request. Clear-text community reported by `diagnostics` |
| Wrong secret | Recognized, no request for two periods, recovery as soon as the file is corrected |
| Absent objects | Missing 64-bit counters, chassis, bridge, interfaces or identity: never replaced with zero |
| Reset counters | Restart, reset of an interface, 32-bit overflow and return to zero after 497 days told apart |
| No write | Only GET and GETBULK, verified on the frames sent to an agent that allows writes |
| Destinations | The designated devices, port 161 |
| Memory of the probe | 33 MB at peak |
| 38 defects deliberately introduced in a copy | All detected, after adding the cases missing from the tests |
| "Box only" and "neighborhood" scenarios | Unchanged, except `rules_version` |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Passed |

**Defects found by these trials, corrected**

- The library hides the refusal of an SNMPv3 account: the probe would have assumed a failure and insisted. It now reads this refusal itself.
- A short answer that ended a column stopped the read without reporting it.
- A temporary refusal while a device was starting suspended the read for 24 h. It is one hour if the credentials have already worked.

**Decisions**

- Dependency added: `gosnmp` 1.47.0 (BSD). No write function is called.
- SNMPv3 `authPriv` mandatory, without MD5 or DES.
- Matching requires that the card seen on the LAN is among those of the device. An SNMP answer does not count as presence.
- One sample per read, as differences and not cumulative values. New `snmp_sample` event, to be confirmed with the API team.
- The serial number of the chassis is kept (`serial_number`). Contact and location are not read.
- Classification rules at version 5.

**Limits and missing tests**

- No trial with a real switch, router or firewall. `aes256c` (Cisco) is not tried.
- A single card per device is linked to the inventory: a router seen through two LAN interfaces may appear twice.
- In a stack of switches, only the first chassis is described.
- ARM64: build only.

**Blockers**: none.

## P20 — SNMP network tables and profiles (2026-12-28)

**Platform**: same as P19. One sub-batch per family: MAC addresses and VLAN, LLDP, IP neighbors, printer, UPS.

| Command run | Result |
|---|---|
| `scripts/lab-p15.sh amd64 p19` (replays P19 and adds P20) | 21 checks of 21. Real IP neighbor table of the kernel; bridge, LLDP, printer and UPS simulated in Net-SNMP |
| VLAN | Attributed only if certain: neither a database shared between VLANs, nor a device seen in several |
| Uplink port | Recognized through LLDP, through the other configured switches or above 3 addresses. No port is then attributed. A phone and its PC keep theirs |
| Incomplete table | Error, overlong table or agent that repeats itself: reported, no port deduced, the other tables are still read |
| Simulated printer and UPS | Recognized. A server that shares printers is not. Unknown levels absent |
| No wrongful merge | No merge, presence or added address. Same private card on two segments: not attributed |
| 52 defects deliberately introduced in a copy | All detected, after adding the cases missing from the tests |
| "Box only" and "neighborhood" scenarios | Unchanged, except `rules_version` |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Passed |

**Defects found by these trials, corrected**

- The addresses of the switch and of the probe counted towards the uplink port threshold.
- `TestPeriodicSending` (P13) failed about once in 150, depending on the randomly drawn sending slot. The defect was in the test. Verified on 13 forced boundary slots.

**Decisions**

- Tables read only with `tables = true`, every 30 min, and rewritten only if they change or after 6 h, to spare the SD card.
- First read on the second pass, to know all the configured switches first.
- `serial_number`, `switch_port`, `vlan` and `neighbor_addresses` are sent to the API, to be confirmed with its team.
- Classification rules at version 6.

**Limits and missing tests**

- No trial with a real switch, router, printer or UPS.
- IPv6 neighbors and vendor-specific tables not read, including the VLANs of some Cisco devices and UPSs without UPS-MIB.
- An uplink port without LLDP, to a switch that is not configured and with at most 3 addresses, passes for an access port.
- ARM64: build only.

**Blockers**: none.

## P21 — Import of Windows DHCP leases (2026-12-29)

**Platform**: native Ubuntu 24.04 AMD64. Portable PowerShell 7.7.1 for the export script, with a fake `DhcpServer` module. Contract: [windows-dhcp-import.md](windows-dhcp-import.md).

| Command run | Result |
|---|---|
| `go test ./internal/leases` | Synthetic export `testdata/dhcp-windows`, real SQLite database, simulated clock |
| Expired leases | Ignored from their expiry, even if the file is not renewed |
| Source conflict | Assignment heard on the LAN, announcement of the device and AD: the most reliable then the most recent value wins, the others stay visible |
| Presence and merge | No presence, address, novelty or merge. Recycled IP: two devices |
| File missing, unreadable, too old, truncated, UTF-16, writable by all | Reported, the inventory is kept |
| `TestObserveWithLeases` | "Box only" scenario with the import: devices already seen unchanged, one `external` device added |
| `TestExportScript` (`PROBE_LAB_PWSH` to be set) | 8 cases: four languages, three time zones, failing scope, previous file kept |
| `FuzzParse`, 30 s | 126,677 runs, no defect |
| 69 defects deliberately introduced in a copy | 65 detected. The other 4 do not change the tested behavior |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Passed |

**Defect found during development, corrected**

- The export script could have produced an incomplete file without an error: the functions of a PowerShell module ignore the `$ErrorActionPreference` of the calling script.

**Decisions**

- Import of a local file: no connection to the DHCP server, no account on the probe, no new dependency.
- Strict CSV format, with UTC dates and an export date. A direct `Export-Csv` is rejected, because its dates depend on the language of the server.
- Only the networks of the site (`scopes`) are imported: a Windows server often serves several sites.
- `dhcp_lease` is not sent to the API. To be decided with its team.

**Limits and missing tests**

- No trial with a real Windows DHCP server, or with Windows PowerShell 5.1.
- Installed binary not tried with this import in the VM: the permissions of the file are verified only by the installer tests.
- A single server. Clients identified by DUID, inactive reservations and IPv6 not read.
- Other products (firewall, Wi-Fi controller): no connector, for lack of an identified product.
- ARM64: build only.

**Blockers**: none.

## P22 — Optional capped throughput (2026-12-29)

**Platform**: native Ubuntu 24.04 AMD64. Real HTTPS downloads from a server on the loopback. Calculation convention: [measurements.md](measurements.md#observed-application-throughput).

| Check run | Result |
|---|---|
| Unit conversion | 12.5 MB in 1 s: 100 Mbit/s. Decimal prefixes |
| Slow, silent or blocked stream | Stops at `max_duration`. Throughput absent if nothing was received |
| Interruption by the server or by the shutdown of the probe | Recorded, with the throughput of the part received |
| Byte limit | Exact, whether the server respects `Range` or ignores it |
| Redirect, 503, unknown certificate, closed port, plain HTTP, forbidden destination, proxy from the environment | No bypass, cause recorded |
| No test by default | Verified on the whole service, with a simulated clock |
| Frequency, one test at a time, restart, clock set back | Simulated clock |
| 70 defects deliberately introduced in a copy | 69 detected after adding tests. The last one is masked by a second identical protection |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Passed |

**Defect found during development, corrected**

- At the duration limit, an interrupted transfer could be recorded as a complete file.

**Decisions**

- `[[throughput]]` section absent by default. Default limits: 50 MB, 10 s, once a day. Maximum: 1 GB, 1 min, once an hour, four targets.
- The host of the ingestion API is rejected as a target.
- New `throughput` event and new `throughput` loss in the contract, to be confirmed with the API team.

**Limits and missing tests**

- No trial on a real Internet or VPN link, nor of the maximum throughput that the probe itself can reach on Raspberry Pi.
- The time of the test cannot be chosen: it may fall during working hours.
- If the server ignores `Range`, a few MB already on their way may exceed the limit.
- ARM64: build only.

**Blockers**: none.

## P23 — Qualification of the deliverables (2026-12-29)

**Platform**: native Ubuntu 24.04 AMD64 and Debian 13 AMD64 VM with KVM. Full results: [qualification.md](qualification.md).

| Check run | Result |
|---|---|
| `TestMatrix`: with or without AD, with or without SNMP, two segments | All visible devices detected, no wrong type |
| `TestLoad`, 1,000 simulated devices | Peak 39 MB. Processor: 1.2% at 20 frames/s, 5.2% at 100 frames/s |
| `scripts/release.sh` | Reproducible archive, with checksums and third-party licenses |
| `scripts/lab-p15.sh amd64` p15, p16 and p17, with the archive | 86 checks of 86 |
| `govulncheck` on both binaries | No known vulnerability |
| `make fmt-check mod-check vet`, `make -j2 test test-race` | Passed |

**Deviations**

- Processor above the 2% target at 100 frames/s. Profiled and slightly reduced. Next steps to be decided after the measurement on Raspberry Pi.
- `TestLoad` runs only on request: the ordinary suite shows it as skipped.

**Missing tests**: ARM64 never run, 24 h on Raspberry Pi 4 with and without tsnet, and the other open checks in [qualification.md](qualification.md#open-checks). The phase remains open until then.

**Blockers**: Raspberry Pi 4 and ARM64 machine not available.

**Next action**: endurance on Raspberry Pi 4.

## Classification by manufacturer name (2026-12-30)

**Platform**: native Ubuntu 24.04 AMD64. `rules_version` becomes 7. No migration.

| Check run | Result |
|---|---|
| `make -j2 -k check` | Passed, `-race` tests included |
| `make -j2 build-linux` | Passed: two static ELF files, 26.4 MB (AMD64) and 24.6 MB (ARM64) |
| `TestClassification` | 102 cases passed, including a PC named `iPhone`, a workstation `deco-PC1` and a Mac named `iPad` |
| "Box only" and "neighborhood" scenarios | Unchanged, except `rules_version` |
| Reading the database of a real LAN trial, 42 devices | `unknown` devices: from 30 to 18. No existing type changed. Name conflicts: from 36 to 3 |

**Decisions**

- A name given by the manufacturer can now suggest a type, with low confidence. It could not before.
- A common word requires a second clue: Apple's DHCP list or service, `udhcp` DHCP client, or HomeKit.
- Apple's random names, in the form of a UUID, are ignored on reading. They stay in the database.
- Vendor by MAC prefix: it will be determined by the API, not by the probe.

**Limits**

- Rules written and measured on the same network: the gain elsewhere is unknown.
- A Deco used as a router is classified as an access point if nothing else reveals it.
- 10 of the 18 devices still unknown give only their addresses.

**Missing tests**: ARM64 built, not run.

## Apple vendor by name (2026-12-30)

`rules_version` becomes 8. An iPhone, iPad or Watch name accepted with an Apple clue also gives the vendor, which was missing without Apple's DHCP list.

`make -j2 -k check`: passed, `-race` tests included. Two cases of `TestClassification` failed before the rule. "Box only" and "neighborhood" scenarios unchanged, except `rules_version`.

## `probe inventory --table` (2026-12-30)

Readable summary of the inventory, one line per device, recent ones first. The JSON format does not change. Names coming from the network are cut at 40 characters and stripped of their control characters.

`make -j2 -k check`: passed, `-race` tests included. A first run had failed on `TestRefusedCredentials`, unrelated to this change: the randomly drawn sending slot could fall in the last second of the wait. The test setup is corrected. Read-only trial on the database of a real LAN: 45 devices shown, columns aligned.

**Limit**: a single IP and a single MAC per device, details remain in `--json`.

## Configuration message, table order and API timeout (2026-12-30)

- A missing configuration file gives "not found" and mentions `--config`. The code is still 3.
- `probe inventory --table`: name, type, vendor, model, IP, MAC, seen. The state column is removed.
- A response that the API finishes just after the deadline is a timeout, no longer an inconsistent response. Revealed by an intermittent failure of `TestFailures` with `-race`, reproduced reliably by `TestLateEndOfResponse`.

`make check` checks: passed, `-race` tests included, run in two parts.

## Output in English (2026-12-30)

Help, errors, logs, `status`, `diagnostics`, inventory table, systemd unit, TOML examples and `deploy/` scripts are in English, with a view to publication. The names of the JSON fields and their codes do not change. The sentences of `problems`, `limits`, `cause` and the state of the files change language.

**Still in French**: documentation, names of the example files, output specific to the labs. The labs look for the new texts, but were not run again.

`make check`: passed, `-race` tests included, run in two parts. On the database of a real LAN, same device types and same JSON fields as before.

## Stable codes in the JSON (2026-12-30)

- Each collector failure has a code (`cause`) and a text (`message`). `since` no longer changes when only the text changes.
- `status --json` and `diagnostics --json` move to `schema_version` 2: `problems` and `limits` are lists of `code`, `subject`, `cause`, `message` objects. The role and state of the files are also codes. A secret that is too open (`exposed`) is told apart from an invalid file.
- The `health` event sends `cause`, never `message`, which may contain paths or addresses of the site.
- `snmp_sample`: `denied` is replaced with `credentials`, `permission` and `file`. The contract stays at version 1, since no receiver exists yet.
- Migration 10: `collectors.message` column. An earlier version then refuses the database.

`make check`: passed, `-race` tests included, run in two parts. Migration tried on a copy of the database of a real LAN: database intact, same devices and same types. **Limit**: labs not run again.

## `since` absent without a result (2026-12-30)

In `status --json` and `diagnostics --json`, a `disabled` or `pending` collector no longer has a `since` field, instead of `0001-01-01T00:00:00Z`. The `health` event does not change: it contains only dated collectors.

`make check`: passed, `-race` tests included, run in two parts. Also seen read-only on the database of a real LAN. **Limit**: labs not run again.

## AGPL license, documentation in English (2026-12-30)

- License: GNU AGPL, version 3 or later, copyright Christophe de Reynal. The components compiled into the binaries are under MIT, BSD, ISC or Apache 2.0 licenses, all compatible.
- Documentation and `CLAUDE.md` translated. Files of `docs/` and `examples/` renamed.
- The release archive contains `LICENSE`, and `LICENCES-TIERCES.txt` becomes `THIRD-PARTY-LICENSES.txt`.

**Still in French**: comments of the `Makefile` and of `scripts/`, output of the labs, names and comments in `testdata/`, messages of the earlier commits.

`make check`: passed, `-race` tests included, run in two parts. Structure, figures and links of each translation compared with the original by a script. **Limit**: labs not run again.

## Scripts, labs and test data in English (2026-12-30)

- Comments and output of the `Makefile`, `scripts/`, `test/` and `testdata/` translated. `testdata/box-seule` becomes `testdata/box-only`, and `testdata/voisinage` becomes `testdata/neighborhood`. In the expected inventories, only device names change.
- `lab-p11.sh` read the results of `probe status` in their former French form: its checks would have failed since the output is in English. Corrected.
- `lab-p15.sh` built the old version from a commit that disappeared when the Git history was rewritten. It now uses the same commit in the new history.

| Check run | Result |
|---|---|
| `make check` | Passed, `-race` tests included, run in two parts |
| `scripts/lab-p15.sh amd64`, p15, p16, p17, p18 and p19, disposable Debian 13 VMs with KVM | 48, 16, 22, 21 and 21 checks, all passed |
| P08, P09 and P11 labs, run as root in the same kind of VM | 55 checks, all passed |

**Limits**: `lab-p14.sh` (real tailnet), `lan-passive.sh` and ARM64 not run.

## Contract: access, slugs and reception rules (2026-12-30)

Choices of the maintainer, recorded in `docs/ingestion.md`. The API is developed by another team, in a separate repository.

- **Access by Tailscale identity**, without a certificate or token: the API is reachable only in the tailnet. A token renewed every 24 h was ruled out: a probe offline for longer would be locked out, for little gain, since the token would sit next to the Tailscale identity.
- **Customer and site declared by the probe**, as slugs asked for at installation and kept in its configuration. This replaces the rule "the API deduces the customer from the authentication". Unknown slugs wait, a change of slugs is approved by a person, a site may have several probes.
- Unknown JSON fields accepted and reported, former streams without effect on the current state, one batch at a time per probe.

**Limit**: documentation only. The probe does not send the slugs yet and still requires a certificate or token. No test run.

## Probe: customer and site slugs, access without credentials (2026-12-30)

- `sync.customer` and `sync.site`: required in `sync` mode, sent in each batch.
- Certificate and token are now optional: the API recognizes the probe by its Tailscale identity.
- `probe install` asks for the full name of the API and the two slugs if the file lacks them, or takes them from `--api`, `--customer` and `--site`. They are written to the installed configuration only. Without a terminal, an incomplete configuration is refused.
- A `503` now also mentions the customer and the site in `probe status`. The code `http_503` does not change.
- Reference receiver: refuses missing or unknown slugs, can identify the probe by its connection. `lab-p14.sh` uses `WhoIs`, `lab-p15.sh` checks the new options.
- **Incompatible configuration**: a probe already in `sync` mode goes through `local` mode to be upgraded, see `docs/operations.md`.

`make -j2 check`: passed, `-race` tests included. `make build-linux lab-build`: both targets compiled. The envelope of a batch sent by the real client matches the OpenAPI schema of the API project.

**Limits**: `lab-p14.sh` (real tailnet, `WhoIs`) and `lab-p15.sh` (VM: QEMU is missing on this machine) changed but not run. The questions of `probe install` are tested with a simulated input and system, not in a real installation as root.

## Contract of 2026-12-31: approval of new probes (2026-12-31)

`docs/ingestion.md` compared with the copy of the API project, then aligned.

- **A person approves each new probe.** The answer is a `503` with `Retry-After: 300`. The probe reports it as `pending`, cause `approval`: no problem in `probe status`, no code 4, no warning in the log. A `503` without `Retry-After` remains a failure.
- **Two sentences of `docs/ingestion.md` are not in the copy of the API project yet**: a `503` has `Retry-After` only when it waits for a person, and the attempt after a `409` may come later than 30 s if other failures came just before. The code of the `409` did not change.
- A very slow download was sent with `mbit_s` at `0`, after rounding: it now keeps its value.
- **Not developed**: proposal 7 (event with a malformed envelope), still to be agreed.

`make check`, run in parts: passed, `-race` tests included. The new tests failed before the change. A batch built with synthetic data was compared with the OpenAPI schema of the API project: its only difference, `storage.losses` at `null`, came from the test, not from the service.

**Tried with the real API and tailnet** (AMD64, commit `a212d01`): a test probe went from `local` to `sync` mode and kept its `probe_uuid`, inventory and queue. Without a key, it reported `not_enrolled`; then `approval`, until the machine was approved in the Tailscale console. The first batch that reached the API was accepted, the queue was emptied and the enrollment key deleted.

**Outage of the real API** (service stopped, connection refused, about 16 min seen from the probe): reported as `unreachable`, a single warning in the log, events kept. The probe resumed by itself, without a restart, and emptied its queue: no event rejected, no loss counted. What the API recorded was not compared. A longer outage and a machine that is switched off were not tried.

**Limits**: the `503` waiting for a person was not seen with the real API, because the probe had been approved there before its first batch: only the tests cover it. The ARM64 deliverable was built, not run. A wrong slug raises no alert on the probe: it is seen in the waiting requests of the API.

## Installation script (2026-12-31)

`deploy/install.sh` installs, configures or upgrades with a single command, in a terminal or through the RMM (`--unattended`). Choices of the maintainer: GitHub releases of this repository, made public, plus the storage of the RMM; one single-use Tailscale key per probe; without a key, `--unattended` refuses before any change.

- **The logic is in `probe install`**, the script only prepares the machine: reading TOML in bash would be fragile. Command line, then file, then default. Until now, an option that contradicted the file was refused.
- Interface and network proposed from the default route. None in case of doubt or VPN.
- `/dev/null` was taken for a terminal by `probe install`. Corrected: with defaults to accept, an upgrade through the RMM would have been refused.
- The script carries the version and the checksum of its archive, hence no `--version` option.
- `probe-rmm.sh restart`: restart verified by a heartbeat.
- `golang.org/x/term` (BSD license), already compiled in through Tailscale, becomes a direct dependency, to hide the typed key.

| Check run | Result |
|---|---|
| `make -j2 -k check` | Passed, `-race` tests included |
| `install.sh` in a temporary root with fake system tools, `curl \| bash` in a pseudo-terminal included | Passed |
| Trial archive of `scripts/release.sh`, real AMD64 program, `--dry-run` only | Passed: questions, detection, precedence, refusal without a key |
| Git history searched for keys, tailnet names, email and network addresses before publication | Only synthetic values found |

**Limits**: never installed on a real machine with this script, nor downloaded from GitHub: no release exists. `lab-p15.sh` has new checks, not run, because QEMU is missing on this machine. ARM64 not run.

## Questions behind a pipe and sudo (2026-12-31)

First trial of `0.1.0-rc1` on a real machine, Ubuntu ARM64 at AWS: with `curl | sudo bash`, the first question never received its answer. Nothing was installed. The earlier test used a pseudo-terminal, but not `sudo`. The cause inside `sudo` is presumed, not established.

- The command becomes `sudo bash -c "$(curl …)"`, which leaves the terminal free. The script refuses the former form, unless `--unattended` is given.
- The question on the mode lists both values, and the first question explains `Enter`.

Tests of `deploy`, `internal/config` and installation: passed.
**Then installed on the same machine** with `sudo bash -c "$(curl …)"` and the published `0.1.0-rc1`, in `sync` mode: download, questions, detection of the interface and of the network, account, unit, key delivered, service started, heartbeat recorded, `Status: healthy`. This is the first run on a real ARM64 processor.

**Limits**: status read 15 s after the start, before the enrollment and the first send. No frame received at that time. Reboot, second run, upgrade and rollback not tried on ARM64. The corrected script itself is not published yet.

## Short status while waiting for approval (2026-12-31)

At the request of the maintainer, `probe status` only shows `Waiting for approval in the API: customer …, site …` as long as a person has not approved the probe. The whole status returns with the approval, or as soon as there is a problem, so as not to hide it. `--json`, the diagnostics and the exit codes do not change. The approval in the Tailscale console is not concerned: it remains a problem, with code 4.

Vet for both targets, all the tests of `cmd/probe`, `deploy`, `internal/config` and `internal/service`: passed. With `-race`: only the tests related to these changes, passed.

## Reminder of the approval in the tailnet (2026-12-31)

`probe status` ends with `Do not forget to approve the device in the tailnet!` and the address of the console, if Tailscale waits for this approval, or if an enrollment key was not used yet. `install.sh` shows the status last, hence the reminder too. Nothing in `local` mode, once enrolled, or if the key was refused. `--json` and the exit codes do not change.

Vet for both targets, all the tests of `cmd/probe` and `deploy`: passed. The new test failed before the change. With `-race`: only the tests related to this change, passed. **Limit**: whether the key is pre-approved is unknown before the first attempt: the reminder may then be unnecessary.

## First connection at once, approvals at the end of the installation (2027-01-01)

Trial of `0.1.0-rc3` on AMD64 at AWS: installed, but the reminder asked to approve a device that Tailscale did not know yet, since the first send could wait 5 minutes. Choices of the maintainer:

- With a waiting key, the service enrolls as soon as it starts, without any request to the API. First send about 15 s after the enrollment. While Tailscale waits for the approval, one attempt about every minute. An enrolled probe keeps its slot.
- `install.sh` ends with `Installation OK` and the approvals to give, instead of the whole status (`probe status --first-contact`). The MSP console is at the address of the API, port 8443. A refused key gives code 3.
- The former reminder is removed from `probe status`. The disk space is no longer asked for, the option and the key of the file remain. A hint about the Tailscale key precedes the questions.
- In a terminal, a key already delivered but not used can be replaced: it may have been refused.

`make -j2 -k check`: passed, `-race` tests included, except the new test of `internal/syncer`, whose own variables were shared without protection. Corrected, then all of this package passed again with `-race`. The enrollment and its approval are tested with a local coordination server.

**Limits**: not tried with the real Tailscale console, nor in a real installation. Labs not run again.

## `probe uninstall` and `probe show-conf` (2027-01-01)

Deletes the service, the program, the configuration, the state, the backups and the account, after the answer `Y`, or with `--yes` for the RMM. Nothing is deleted if the service does not stop. An account named `probe` that belongs to a person (identifier from 1000) is kept. The command reminds to remove the probe from both consoles.

`probe show-conf` shows the configuration file unchanged, even if it is invalid, then with code 3.

Vet for both targets, all the tests of `cmd/probe` and `internal/service`, also with `-race` for those of this change: passed. **Limits**: tried below a temporary root only, never on a real system. New checks in `lab-p15.sh`, not run.

## Abrupt stops and SNMP restarts (2027-01-01)

The API wants to report abrupt stops. Found on a real probe after a real power cut. Contract change accepted by the API team.

- `restarted` was always `false` on the first SNMP read of a run: the previous one was only in memory. The last saved answer is now read again, for `restarted` only.
- The last 100 clean stops are no longer sacrificed when space is short. Bounded, because a service that fails at each start stops every 10 s.
- If the last write fails, the stop is tried again without the results, for 5 s.
- New optional field `service.machine_uptime_at_start_s`. Measured at the start rather than at each heartbeat: it tells a restart of the machine without using the date.

`make -j2 -k check`: passed, `-race` tests included. The tests of the stops failed before the change, that of `restarted` too, in a copy. Both targets compiled.

**Limits**: not installed on a real probe, labs not run. A device that restarted and already runs longer than before the stop of the probe is not reported. A stop is still not saved if the disk refuses any write, or if a collector does not end within the 30 s of systemd.

## Hours, intervals and grouping of the link results (2027-01-01)

The maintainer wants to choose when each link is measured, and to send less to the API. Choices of the maintainer: one result per hour unless the verdict changes, hours and days per link, no measurement at all outside.

- New keys `hours` and `days` in `[[links]]` and `[[throughput]]`, with a required `timezone`: many machines are set to UTC. Time zones are compiled into the program (`time/tzdata`).
- `every` of a link goes up to `1h` instead of `5m`.
- Outside its hours, a link is `disabled` with the new cause `schedule`: the API knows that the silence is expected.
- The windows of 5 min wait in `link_metrics` (new column `queued`, migration) and are grouped in the transaction that feeds the queue. A power cut does not lose the current hour. `merged` becomes ordinary in the events, whose format does not change.
- With 10 stable links: about 240 `link_window` a day instead of 2,880. The number of requests does not change, because `health` still leaves every 5 min.

`make -j2 -k check`: passed, `-race` tests included. Both targets compiled. `TestQuota` now uses unstable links: with stable ones, the queue no longer fills the database.

**Limits**: not yet run on a real probe, labs not run again. The API team must accept a `link_window` that arrives an hour after the previous one. An older program refuses the migrated database: a rollback requires the backup.

## Names given by the manufacturer and false Windows (2027-01-01)

On the test probe, 25 devices out of 57 had no type, and a TP-Link Archer router was given the Windows OS.

- `MSFT 5.0` is no longer enough when the requested options are known: without 44, 46 and 47, which Windows always requests, the OS stays unknown.
- New names: `Blink DHCP`, `Reolink`, Mammotion RTK station, `Archer_<model>` (without type: router or access point).
- Default names of Wi-Fi modules (`mysimplelink`, `ESP_`, `WIFIWASHMACHINE-`) count only if they contain the end of the MAC address of the device itself. The prefix is still not used.
- `RulesVersion` becomes 9. Names such as `wlan0`, `Client` or `Hub` remain without a rule.

`make -j4 -k check`: passed, `-race` tests included. The replays change only by `rules_version`. Inventory of the test probe read again with the new rules, read-only: 8 more devices have a type, Archer corrected, no other known device changed.

**Limits**: each rule rests on one or two devices of a single site. The maintainer confirmed the Reolink and Mammotion devices, not the others. The running test probe was not updated. ARM64 analyzed by `go vet`, not built.

## Identification by the services of the devices (2027-01-01)

Some devices remain unknown after listening, ARP and the names. Choices of the maintainer: an optional module, used after the other methods; SSH, IPP and HTTP on and SMB and RDP off once it is enabled; unknown and incomplete devices.

- New section `[identification]`, off without `enabled = true`. New package `internal/identify`, without a new dependency. The rule of `CLAUDE.md` on port scans has changed accordingly.
- The goal is little noise, not evasion: steady pace, ordinary connections, the probe names itself. No method guarantees that an EDR stays silent.
- No account is presented. For SMB, the exchange stops at the challenge: a test checks that the message that authenticates is never sent.
- A contact is carried by an ordinary observation, hence the same transaction, and kept in `identification_attempts` (migration) so that a restart does not contact everything again.
- An answer is kept only if the address still belongs to the same device 12 s later, once the observations are saved.
- Left out: HTTPS (certificates that cannot be validated), port 9100 (may print), SMBv1.
- `RulesVersion` becomes 10.

All the parts of `make check` passed, `-race` included, run separately with `cmd/probe` split in three. Both targets compiled. Each of the five decoders fuzzed for 30 s. Deliberate errors introduced in a copy were detected. On a copy of the database of the test probe, with simulated connections: migration done, 10 devices out of 59 contacted in the first round.

**Limits**: no real device was contacted, and neither was an EDR. The rules on web pages come from what is known of the manufacturers, not from answers observed here. SMB and RDP were only tried against simulated answers. ARM64 compiled, not run. An older program refuses the migrated database: a rollback requires the backup.

## Private MAC addresses forgotten sooner (2027-01-01)

The API team reported many stale rows on the test site: 16 of the 25 had a private MAC. Choice of the maintainer: 14 days instead of 30 for these devices. The API team had suggested 7: a phone absent for a week would then come back as new.

- Applies to a device whose only identifiers, apart from its IP addresses, are private MACs. A public MAC or a directory account keeps the previous rule. The probe must still have listened for 5 of the last 7 days.
- No change to the format of the contract: these devices leave the full inventory sooner, and one that comes back after that has a new UUID and a new `device_new`.

`make -j2 -k check`: passed, `-race` tests included. The new cases failed before the change.

**Limits**: no effect yet on the test site, whose database is 3 days old. Installed there with 0.1.0-rc8, see below.

## Merge after a change of private MAC (2027-01-01)

On the test site, a device that is probably part of the box took a new private MAC at each of the four network restarts of the day, hence five entries. The API team left the decision to the probe.

- New rule `private_mac_rotation`, strict because a merge cannot be undone. Criteria in the README. The wait of 30 min is longer than the interval between two writes, so that a former MAC still active is noticed.
- Entries already left by such changes are merged one after the other, if each followed the previous one.
- New optional field `rule` in `device_merged`, and new column `merge_rule` (migration). The oldest entry is kept, as before.
- A former private MAC leaves the device after 14 days. Otherwise the list of cards would grow at each change.
- Left out: merge without the same address. It would have brought together two Macs of different models. Most Apple devices of the site got another address with their new MAC and stay separate.
- Left out for now: UPnP and AirPlay identifiers, whose stability is not known, and the DHCP client identifier, often derived from the MAC.
- `conflict` is unchanged.

`make -j2 -k check`: passed, `-race` tests included. The tests of the merge failed before the change. Both targets compiled.

On a copy of the database of the test probe, with a simulated confirmation of each private MAC: 59 devices become 55, and the four merges concern only this device.

The API team gave its go-ahead and stores `rule` since 2027-01-01 18:08 UTC. Version 0.1.0-rc8 installed by the maintainer on the test probe at 18:18 UTC: migration done, 59 devices became 55 in less than two minutes, the four expected merges were sent and none was rejected.

**Limits**: one probe only, AMD64, observed for a few minutes. Forgetting after 14 days not observed yet on a real probe. Two different devices that meet all the criteria would be merged for good. An older program refuses the migrated database: a rollback requires the backup.

## Public address declared to the API (2027-01-02)

The API only sees the Tailscale address of a probe and needs the public address of the site. The probe sets the contract.

- New optional field `public_ip` (`v4`, `v6`) in the batch, not an event: it describes the current request, so nothing is stored and there is no migration. It also reaches the API before the approval. `schema_version` stays at 1.
- Source: the embedded Tailscale node, asked again before each series of batches, 5 s at most. No third-party service, no new flow, no setting.
- An unknown address never holds the data back, and an old one is never repeated. If the private network is not available, the report is the same as before.
- Left out: a web service that returns the address (one more destination), and a fallback when UDP is blocked.

`make -j4 -k check`: passed, `-race` tests included. The new tests failed to compile before the change. Both targets and the lab compiled. The STUN exchange was only tested with a relay on the loopback.

**Limits**: no real public address was obtained yet: `lab-p14.sh` now checks it, but was not run. Unknown where UDP is blocked. `MagicSock` is an internal interface of Tailscale: the loopback test must pass again at each update. Install on a probe only once the API is known to accept the field. ARM64 compiled, not run.

**Released and installed** (2027-01-02): the API team gave its go-ahead. `0.1.0-rc9` published as a pre-release, then installed by the maintainer on the test probe at 07:27 UTC, from rc8. Status healthy, no restart. The first batch was accepted at 07:30:20 UTC, and no event was rejected.

The API team confirmed on the same day that it receives `public_ip`: the first real public address obtained through the Tailscale relays. The maintainer checked that it is the address of the box. This check is closed in `qualification.md`.

**Limits**: `lab-p14.sh` still not run. One probe only, AMD64, observed for three minutes.

## First run on a Raspberry Pi (2027-01-02)

`0.1.0-rc9` installed by the maintainer with `install.sh` on a Raspberry Pi 3 Model B, Debian 13 ARM64, in `sync` mode, over Ethernet. Results read by the maintainer after 1 h 14 min, figures in [qualification.md](qualification.md#deliverables): status healthy, 14,482 real frames and none lost, 40 MB of memory, 0.7% of a core, last send 1 min before.

- Closed in `qualification.md`: real frames on ARM64, real capture with real transport in the same service, and `install.sh` up to the first send.
- 30 devices seen out of about 50, an estimate of the maintainer: passive listening does not see silent devices, and one hour is short. To be compared after 24 h.
- The kernel does not offer the `memory` controller: the `MemoryMax=256M` of the unit is not applied there. Noted in `operations.md`. The unit is unchanged.
- `get_throttled` gave `0x50000`: under-voltage and throttling since the boot, not in progress. The maintainer then changed the power supply: `0x0` 25 min after the new start.

- Reboot after this change: service started by itself, status healthy, 32 devices in the inventory, sending resumed, no loss.
- Late clock at the start, confirmed by the log: this machine has no battery-backed clock (`RTC time: n/a`). The service started at 14:40:05 by its clock, and the time was only set at 14:41:58, hence 27 min of operation shown on a machine up for 25 min. What was recorded before carries a time too early, by about 2 min here, by more after a longer stop. `internal/measure` already handles a clock jump, the inventory does not. Nothing changed for now.

Documentation only: `make check` not run.

**Limits**: one hour, one machine, about 3 frames/s, no active function enabled. A Raspberry Pi 3, not the Raspberry Pi 4 of the targets. Upgrade, rollback and 24 h not tried.

## Late clock at the start (2027-01-02)

Seen on the Raspberry Pi 3, see above: the first observations carried the time of the last stop. After a long stop, the dates of first sighting would be wrong, and so would the comparisons of `private_mac_rotation`.

- The observations and the listening periods of the first minutes wait in memory, then are dated again with the monotonic clock. Conditions in the README. The heartbeat is still written during the wait.
- A date read from a file, such as a Windows DHCP lease, is not changed.
- Left out: making systemd wait for the time, because the service might never start on a site without Internet. Asking the kernel is not possible either, the isolation of the service forbids it: the probe looks at the file left by `systemd-timesyncd`.
- No migration, no change to the contract or to the rules.

The new tests failed before the change: corrected clock, offline, stop during the wait, time already set, old machine.

All the parts of `make check` passed, `-race` included, run separately. Both targets compiled. ARM64 not run.

**Limits**: simulated clock, not tried on the Raspberry Pi. A time set after the 5 min corrects nothing already written. SNMP readings and throughput tests made before the correction keep their date: only the observations are dated again. For the optional sources (SNMP, DNS, directory, identification), the correction itself has no dedicated test.
