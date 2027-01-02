# Qualification of the deliverables

State as of 2027-01-02. **This version is not ready for production**: the open checks at the end of this page require hardware or a decision.

## Site matrix

`go test -run TestMatrix -v ./cmd/probe`, one minute. Synthetic frames, real collectors, real LDAPS and SNMP exchanges on the loopback, real SQLite database.

| Site | Visible | Detected | Wrong types | Unknown types | Unknown names | Unknown systems |
|---|---|---|---|---|---|---|
| Box only | 9 | 9 | 0 | 5 | 4 | 1 |
| With AD | 9 | 9 | 0 | 3 | 4 | 0 |
| With SNMP | 11 | 11 | 0 | 6 | 5 | 1 |
| With AD and SNMP | 11 | 11 | 0 | 4 | 5 | 0 |
| Two segments, AD and SNMP | 20 | 20 | 0 | 9 | 9 | 1 |

- **Visible**: the devices of which at least one frame, or one row of an SNMP table, reaches the probe. A silent device is not included.
- **Unknown systems**: only among the devices whose system should be known.
- The set contains a Windows PC that blocks ICMP and a printer with a fixed address. No missing source is required.
- AD adds an old workstation never seen, shown as `external` and not as present.
- The same names in two segments cause no merge.
- **This set is small and made up**: these proportions do not predict those of a real site.

## Load

`PROBE_LOAD=5m go test -run TestLoad -v ./cmd/probe`, Ubuntu 24.04 AMD64, Celeron 3865U at 1.8 GHz, local disk. 1,000 simulated devices, a quarter of which also announce services. The API is unreachable, so the queue grows. **Without tsnet or real capture**, and the simulator is included in the figures.

| Received traffic | Duration | Memory, peak | Processor | Writes |
|---|---|---|---|---|
| 100 frames/s | 5 min | 38 MB, 39 MB | 5.2% of a core | 9 to 10 MB per hour |
| 20 frames/s | 3 min | 36 MB, 36 MB | 1.2% of a core | Not significant over 3 min |

Discovering the 1,000 devices in 10 s writes about 2.7 MB, only once. tsnet adds about 10 MB of memory (P14 measurement).

| Target | Provisional finding |
|---|---|
| Memory at rest < 64 MB, peak < 128 MB | Met here, with tsnet included |
| Processor < 2% of a core | Met at 20 frames/s, **exceeded at 100 frames/s** |
| Local data ≤ 500 MB | Cap applied and verified in P16 |

**These targets are for a Raspberry Pi 4 over 24 h: they are not met until this measurement is made.**

Processor breakdown at 100 frames/s: program wake-ups on each frame (40%, simulator included), database writes (24%, mostly the preparation of SQL statements), decoding and grouping (15%). The grouping key was made lighter: from 5.7% to 5.2% in total. Proposed adjustments, to be decided after the measurement on Raspberry Pi: read frames in batches, and keep SQL statements prepared.

## Deliverables

`0.0.0-essai` trial archive produced by `scripts/release.sh`: two bit-for-bit identical builds, 20 MB compressed. Refusals verified: uncommitted changes, malformed version.

`LAB_RELEASE=<archive> scripts/lab-p15.sh amd64 [p15|p16|p17]`, disposable Debian 13 AMD64 VMs with KVM, archive checksums verified before use:

| Trial | Successful checks |
|---|---|
| Installation, double installation, isolation, OS reboot, upgrade, rollback | 48 of 48 |
| Full disk, abrupt VM cut, recovery | 16 of 16 |
| Real capture in an isolated network (P07 and P17 labs) | 22 of 22 |

- **Upgrade**: identity and devices kept. A wrong checksum and another architecture are refused. A defective version is automatically replaced by the previous one.
- **Rollback**: successful to a version with an older database, by restoring the backup.
- **Memory of the installed service**, `sync` mode without a reachable private network: 38 MB.

**ARM64**: first started on a virtual machine at AWS with Ubuntu (2026-12-31), installed by `install.sh`. Then run on a **Raspberry Pi 3 Model B**, Debian 13, kernel `6.18.65+rpt-rpi-v8`, with `0.1.0-rc9` installed by `install.sh` in `sync` mode, over Ethernet (2027-01-02). Real frames and sending to the API work in the same service. Measured after 1 h 14 min, passive listening only, about 3 frames/s. 30 devices seen, 25 of them recent, out of about 50 according to the maintainer:

| Measurement | Result |
|---|---|
| Memory, peak | 40 MB, 41 MB |
| Processor, average since the start | 0.7% of a core |
| Writes | 13.7 MB since the start, first discovery included |
| Frames | 14,482 received, 0 lost |
| Service | Healthy, no restart, no warning in the log |

The machine had reported an under-voltage and a throttling since its boot. The maintainer changed the power supply and started it again: 25 min later, no under-voltage, service started by itself, status healthy, inventory kept and sending resumed. Endurance, upgrade and rollback are not verified on ARM64. This is neither the target hardware nor the target load.

## Security

| Check | Result |
|---|---|
| `govulncheck -mode binary` on both binaries | No known vulnerability as of 2026-12-29 |
| Licenses of the compiled components | Present for each one, included in the archive |
| Service rights, private state files, no secret in the log or the diagnostics | Verified in the VM, see "Deliverables" |
| No TCP port listening, no command accepted from the API | Verified in the VM and by the P13 tests |
| Refusal of probe → probe and API → probe | Verified in P14 in a test tailnet |
| Confidentiality between customers | The probe declares its customer and site; the API refuses unknown slugs, and a person approves each new probe and each change. Accepted limits in [ingestion.md](ingestion.md#access-and-identity). To be validated in the API project |

## Sizing for 1,000 probes

| Situation | Volume |
|---|---|
| Normal operation | 1,000 batches every 5 min, or 3.3 requests per second, spread by an offset specific to each probe |
| Full inventory | Once a day per probe, at a moment specific to each one |
| Recovery after an API failure | Attempts are spaced out up to about one hour: the probes come back over this period, not all together. Each one then sends one batch per second, of at most 500 events, until its queue is empty |

The ability of the API to handle the load is validated in its own project.

## Open checks

| Check | What it takes |
|---|---|
| 24 h on Raspberry Pi 4 with 1,000 devices, tsnet connected then without tsnet | A Raspberry Pi 4 |
| ARM64: upgrade and rollback (installation, start, real frames and reboot done) | The same, or a virtual machine |
| Real power cut and SD card wear | The same |
| Ubuntu and Raspberry Pi OS: upgrade, rollback (installation done on ARM64) | Two disposable VMs or machines |
| Tailscale identity after an upgrade | An enrolled test node |
| Real Windows AD, Windows DHCP server with PowerShell 5.1, SNMP switch, printer and UPS | A lab site |
| P17 protocols sent by real devices | Passive listening on an authorized LAN |
| Effect of active checks on the EDR | The security team |
| Identification by the services: answers of real devices, and effect on the EDR, first without then with SMB and RDP | A pilot site, then a workstation protected by the EDR, with the security team |
| Ingestion contract | The API team, see [ingestion.md](ingestion.md) |
| Probe recognized by its Tailscale identity, without a certificate or token | `lab-p14.sh` again, in the test tailnet |
| `install.sh`: second run, upgrade (download, installation, start, enrollment and first send done) | A published release and a disposable VM |
| Signature of the archive | The MSP's release tooling |
