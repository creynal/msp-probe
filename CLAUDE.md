# CLAUDE.md

`probe`: a standalone network inventory and quality probe for MSPs, on 64-bit Debian and Ubuntu (AMD64, ARM64, including Raspberry Pi). A single Go binary, local SQLite, periodic sending to a private API through Tailscale.

Initial development is finished; the project is in its improvement phase. This file contains the rules to follow. How it works is described in `README.md` and `docs/`.

## Working here

- Everything in the repository is in English: code, comments, documentation, and everything the probe displays or ships (help, errors, logs, systemd unit, TOML examples, `deploy/`). Answer the maintainer in French.
- Look at the Git state before changing anything and preserve the user's work. Changes limited to the need, no cross-cutting rewrite.
- Write a failing test first, then the minimum of code. Run the checks, review the diff.
- Never present as successful a test that was skipped, simulated or not run. Cross-compilation validates neither startup nor network behavior.
- Update the relevant documentation in the same batch. Add a short entry at the end of `docs/progress.md`: change, checks run, results, limits. This log is long: read only the useful part.
- Finish with a short report: files changed, evidence, limits.
- Do not push, publish, deploy or change a production network without an explicit instruction. The same rule applies to global tools and the rights of the machine.
- Do not run the agent as root. Labs that require `sudo` are run by the user.

## Commands

```sh
make -j4 check          # format, modules, vet, tests, tests -race
make -j2 build-linux    # both deliverables, in dist/
export GOFLAGS=$(make -s goflags)   # mandatory before any direct go command
go test -count=1 -run 'TestName/subtest' ./internal/inventory
go test ./cmd/probe -run Replay -update   # regenerates the expected JSON: review its diff
go test -run '^$' -fuzz '^FuzzName$' -fuzztime 30s ./internal/decode   # one package and one target at a time
```

Without these `GOFLAGS`, unwanted Tailscale features are compiled in, and everything is recompiled. Isolated labs `scripts/lab-p*.sh`: see the README.

## Where to look

| Topic | File |
|---|---|
| Configuration, evidence drawn from frames, classification rules, retention, exit codes | `README.md` |
| API contract | `docs/ingestion.md` |
| Calculation of measurements, SNMP, throughput | `docs/measurements.md` |
| Tailscale transport and enrollment | `docs/tailnet.md` |
| Installation and upgrade through the RMM | `docs/operations.md`, `docs/technician-guide.md` |
| Import of Windows DHCP leases | `docs/windows-dhcp-import.md` |
| Measured consumption and checks still open | `docs/qualification.md` |
| History and reasons for the choices | `docs/progress.md` |

## Scope

- Three functions: continuous local inventory, measurement of links to designated targets (optional and capped throughput), read-only SNMP on configured targets.
- **The reference site has only an Internet box and an unmanaged switch.** The probe must be useful there without any account or administration access, and offline. Any other module is optional, disabled by default, and its failure does not affect the others.
- Out of scope: web interface, administration server, remote shell, command from the API, automatic updates (reserved for the RMM), agent on workstations. The API, the portal and the enrichment from Intune, Huntress or Acronis belong to other projects.

## Architecture

Sources → observations → matching → SQLite transaction with the send queue → HTTPS batches. Classification is computed on reading and is not stored.

- **A single persistence path.** Inventory, measurements and SNMP go through the same transaction, which also writes the event to `outbox`. A collector does not write directly to the database and does not call the API.
- **Capture and decoding are separate.** Only the capture is specific to Linux (`*_linux.go`, with a `!linux` adapter). Decoding remains portable and testable with in-memory frames.
- **Two independent network paths.** tsnet is used only for ingestion, without fallback through the Internet. Measurements go through the network of the host.
- **The API commands nothing.** A response acknowledges or reports an expected error, never a configuration, a URL or an update.
- Bounded queues, timeouts and concurrency, `context.Context` everywhere, no permanent goroutine per device. Losses and saturations counted and reported. Clean shutdown on SIGTERM.
- A single writer per state directory. The read commands open the database read-only and send nothing.
- Grouped writes to spare SD cards. Transactional migrations, backup before an incompatible migration. Never hot-copy the SQLite file without its WAL.
- At-least-once delivery, stable event identifier. Only acknowledged events are purged in normal operation. No silent erasure.
- `CGO_ENABLED=0` in production. No external tool or daemon required at runtime. Standard library first: for any addition, check license (compatible with the AGPL), version and compilation of both targets.

## Inventory

- **Unknown is a valid result.** Keep `unknown` and the conflicts rather than guessing a type, an OS or a merge of devices.
- An IP, a name or a MAC alone is not enough to durably merge two devices. Think of recycled IPs, private MACs, duplicate names and docking stations.
- Each attribute keeps value, source, UTC time, confidence and rule. A lease, an AD entry or an old ARP table do not prove a presence. A collection failure must not make the devices disappear.
- Deterministic rules. Increase `RulesVersion` on each rule change. A name given by the manufacturer may suggest a type, with low confidence, with a second clue if the word is common. DHCP options do not give a version of Windows.
- The MAC prefix is never used to deduce a type or an OS. The vendor by prefix will be determined by the API: no IEEE table in the probe.

## Security

- Sending only if configured, to verified destinations, within the defined segments, exclusions and budgets. Strictly passive mode must remain possible. Never answer in place of another device.
- No port sweep, vulnerability search, credential testing or EDR evasion. One exception to the absence of contact with the services of the devices: `[identification]`, off by default, with a closed list of ports, one short connection at a time and no credentials, only to devices already in the inventory that remain unknown or incomplete. It stays slow and declares itself; it never hides. SNMP: never SET nor community guessing; v2c only if enabled for the target.
- Network data is not trusted: bounded sizes, and never follow an SSDP URL, a redirect, an LDAP referral or an announced target.
- Never disable TLS validation, including for LDAPS.
- Service under a non-root account, with `CAP_NET_RAW` only. No application port listening, no advertised route, exit node, SSH, Serve or Funnel. Tailscale policy: `tag:probe` to `tag:ingest` on TCP 443 only. Never apply it automatically to a production tailnet.
- The tsnet identity is specific to each probe, never cloned. Tailscale proves that a machine is a probe; the customer and site slugs, declared in its configuration, say where it is. The API creates no customer or site from a batch, and a person approves each new probe and any change of slugs.
- Secrets referenced from TOML without being written there, files in 0600. No secrets, packet bodies, or superfluous customer or personal data in logs, tests, exports or repositories. Never a signing key in the repository.

## Tests

- Ordinary tests: synthetic data, temporary databases, loopback. Labs require an explicit choice and refuse any fallback to the real LAN.
- Every change keeps the `testdata/box-only` and `testdata/neighborhood` scenarios conforming. Decoders: cover truncated, malformed and oversized frames.
- Targets on Raspberry Pi 4, **not yet verified**: memory at rest < 64 MB, peak < 128 MB, processor < 2% of a core, data ≤ 500 MB.
- Do not declare the version ready for production as long as the critical checks in `docs/qualification.md` remain open, notably real ARM64 and 24 h on Raspberry Pi 4.
