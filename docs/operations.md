# Installation and upgrade through the RMM

64-bit Debian or Ubuntu with systemd. All commands run as root. The probe never downloads updates: only `install.sh`, run by a person or the RMM, downloads a release.

## Archive

`scripts/release.sh <version>` produces `dist/release/probe-<version>.tar.gz` and its SHA-256 checksum, from the last commit. It also produces `install.sh`, delivered next to the archive and tied to it by its checksum. It refuses to run if uncommitted changes remain. Two runs on the same commit, with the same Go version, give a bit-for-bit identical archive.

| Content | Use |
|---|---|
| `probe-linux-amd64`, `probe-linux-arm64` | Programs, without dependencies |
| `deploy/probe-rmm.sh` | Upgrade, rollback, verified restart |
| `deploy/export-dhcp-windows.ps1` | Optional, see [windows-dhcp-import.md](windows-dhcp-import.md) |
| `examples/`, `docs/`, `README.md` | Configurations and procedures |
| `LICENSE` | License of the probe (AGPL) |
| `THIRD-PARTY-LICENSES.txt` | Licenses of the components compiled into the programs, to be kept with them |
| `VERSION`, `SHA256SUMS` | Commit, compiler, checksum of each file |

On receipt, then for each delivered file:

```sh
sha256sum -c probe-1.0.0.tar.gz.sha256
tar -xzf probe-1.0.0.tar.gz && cd probe-1.0.0 && sha256sum -c SHA256SUMS
```

**Signature**: a checksum delivered next to the archive detects a copy error, not a substitution. The MSP's release tooling therefore signs `probe-<version>.tar.gz.sha256`, with a key kept outside this repository and outside the RMM. The RMM verifies this signature before any deployment, then gives `probe-rmm.sh` the checksum read from `SHA256SUMS`.

## Files

| Path | Content | Permissions |
|---|---|---|
| `/usr/local/bin/probe` | Program | root, 0755 |
| `/etc/probe/config.toml` | Configuration, without secrets | root:probe, 0640 |
| `/etc/probe/` | Optional certificate, key or token of the probe | key and token: probe, 0600 |
| `/etc/probe/dhcp-windows.csv` | Optional: [exported leases](windows-dhcp-import.md) | root:probe, 0640 |
| `/var/lib/probe/` | Database, identity of the probe and of the private network | probe, 0700 |
| `/etc/systemd/system/probe.service` | Unit, replaced on each installation | root, 0644 |
| `/var/backups/probe/` | Last two backups, **with the identity of the probe** | root, 0700 |

The log is in journald: `journalctl -u probe.service`.

## Installation script

`install.sh` checks the machine, obtains the archive, verifies its checksum, installs or upgrades, starts the service, waits for a heartbeat, then for the first connection to the private network. Running it again changes nothing if everything is already in place.

For a technician, in a terminal:

```sh
sudo bash -c "$(curl -fsSL https://github.com/creynal/msp-probe/releases/latest/download/install.sh)"
```

With options, after a word that serves as a name: `sudo bash -c "$(curl …)" probe-install --customer acme --site headquarters`. **Not `curl … | sudo bash`**: the answers may never reach the script, which refuses this form unless `--unattended` is given. For the RMM, deliver `install.sh` and the verified archive:

```sh
PROBE_AUTH_KEY=<key> ./install.sh --unattended --archive probe-1.0.0.tar.gz \
  --config msp.toml --customer acme --site headquarters
```

**Each setting comes from the command line, or else from the TOML file, or else from its default.** Without `--config`, the file is the installed configuration, if any. If an option replaces a value of the file, the installed copy loses its comments.

| Option | Default |
|---|---|
| `--api`, `--customer`, `--site` | None, required in `sync` mode |
| `--auth-key-file`, or the `PROBE_AUTH_KEY` variable | None, required in `sync` mode for a probe not enrolled yet |
| `--mode` | `sync` |
| `--interface` | The one of the IPv4 default route. None if there is a doubt or if it is a VPN |
| `--segment` | The private IPv4 networks of the interface |
| `--exclude` | None |
| `--max-megabytes` | 500 |
| `--archive`, `--sha256` | Download from GitHub, published checksum |

- `--unattended` asks nothing. Anything missing is refused before any change.
- `--dry-run` shows the resulting configuration and the origin of each value.
- **The key is not an option**, because the list of processes would show it. Create one single-use key per probe. For a probe already enrolled, the key is ignored: a job can be run again. To enroll a revoked probe again, see [tailnet.md](tailnet.md).
- Other settings (SNMP, directory, links...) are only in the TOML file. ARP discovery remains disabled by default.
- **Each script only installs its own version.** For another one: `releases/download/v1.0.0/install.sh`.

| Code | Meaning |
|---|---|
| 0 | Succeeded, even if the probe still waits for its approval |
| 1 | Upgrade failed, previous version in service |
| 2 | Refused, nothing installed. In a terminal, an upgrade may already be done: only the new settings are then refused |
| 3 | Action required on the machine, for example a refused enrollment key |

At the end, the script only shows `Installation OK` and what a person must still approve, in this order:

```
Please approve the probe probe-1a2b3c4d in the Tailscale console
Next, please approve the probe probe-1a2b3c4d in the MSP console : https://ingest.example.ts.net:8443
```

With a pre-approved key, only the MSP console remains. If nothing answers within 90 s, a warning gives the cause, with code 0: the probe tries again by itself. **The address of the MSP console is that of the API, on port 8443**: it is not checked, and the browser of the technician must have access to this tailnet. The probe itself never connects to it. `probe status --first-contact` gives the same text again.

The checksum in the script detects a damaged archive, not a compromised GitHub account. The RMM therefore uses a copy verified as described in "Archive".

### Publishing a release

From a clean commit, after the tests. The release must not be a pre-release, or `latest` ignores it:

```sh
scripts/release.sh 1.0.0
gh release create v1.0.0 --target "$(git rev-parse HEAD)" dist/release/probe-1.0.0.tar.gz dist/release/probe-1.0.0.tar.gz.sha256 dist/release/install.sh
```

## First installation without the script

1. Deliver the binary for the right architecture and check its SHA-256 checksum.
2. Prepare the configuration. `storage.state_dir` must remain `/var/lib/probe`.
3. For sync, the AD directory or SNMP, first put the secrets in `/etc/probe/`. The installation corrects their permissions.
4. Install, then start:

```sh
./probe install --config site.toml
systemctl start probe.service
probe status
```

`probe install` takes the same settings as the script, with the same precedence. In a terminal, it asks for what is missing. Without a terminal, it takes the defaults, and refuses if a required value is missing.

```sh
./probe install --config site.toml --api ingest.example.ts.net --customer acme --site headquarters
```

These values are written to `/etc/probe/config.toml` only. The upgrade keeps them.

`probe install` creates the `probe` account, puts the files in place and enables the service at boot. Running it again changes nothing if everything is already correct. It neither starts nor restarts the service.

The enrollment key is then delivered as described in [tailnet.md](tailnet.md). The API records nothing from a new probe before a person approves it in the API: until then, `probe status` only says `Waiting for approval in the API`, with the customer and the site, without code 4. If there is also a problem, the whole status is shown. **An RMM does not see a wrong slug as an error**: watch the waiting requests in the API, or the collector `sync` in `state` `pending` with the `cause` `approval`. **Never clone a machine on which the probe has already started**: two probes would have the same identity.

## Changing the configuration

`probe show-conf` shows the installed file, and `probe show-conf >new.toml` makes a copy of it to edit.

```sh
probe check-config --config new.toml && probe install --config new.toml && systemctl restart probe.service
```

## Enabling identification

`[identification]` contacts the services of the devices, see the [README](../README.md#identification). SSH, IPP and HTTP are on once it is enabled, SMB and RDP are not. An EDR, a firewall or an identity monitoring tool may report these connections.

1. Obtain the agreement of the customer and of the security team, in writing, with the list of protocols.
2. Give the probe a fixed address, and declare it in the EDR and the SIEM as an inventory tool. Do not disable a protection.
3. Exclude fragile devices with `inventory.exclusions`: medical, industrial, old printers.
4. Enable it on a pilot site with SSH, IPP and HTTP only. After a week, review the alerts with the security team.
5. Add `smb = true` only with their explicit agreement, after a trial on a protected workstation. Then `rdp = true` if it is really useful.

`probe status` counts the contacts by result: `answered`, `closed`, `silent`, `invalid` (another protocol), `moved` (address taken over by another device), `failed` (problem of this machine), `interrupted`. A closed port is not a failure. To stop everything: `enabled = false`, then restart the service.

## Upgrade

[deploy/probe-rmm.sh](../deploy/probe-rmm.sh) is to be delivered by the RMM with the new binary, both taken from the archive:

```sh
probe-rmm.sh upgrade ./probe-linux-arm64 <expected sha256>
```

It checks the checksum, architecture, configuration and disk space before stopping the service. It then backs up the state, replaces the binary and waits for a heartbeat. If the new version does not work, it puts the previous one back in service. The configuration, UUID, certificates and Tailscale identity are kept.

| Code | Meaning |
|---|---|
| 0 | Succeeded |
| 1 | Failed, previous version in service |
| 2 | Refused, service unchanged |
| 3 | Intervention required. The message gives the backup |

A degraded state, for example an unreachable API, does not cancel the upgrade: check `probe status` afterwards.

The checksum must come from a source separate from the binary. Signing is the job of the MSP's release tooling, and no signing key goes into this repository.

**Probe already in `sync` mode without `customer` and `site`**: the upgrade is refused, code 2, because the new version requires them and the old one does not know them. Install the same configuration in `local` mode, without the `[sync]` section, restart, upgrade, then install the `sync` configuration. In `local` mode, what is already in the queue is kept.

## Verified restart

`probe-rmm.sh restart` restarts the service and waits for a heartbeat: code 0, or 3 if the service does not work.

## Rollback

```sh
probe-rmm.sh rollback
```

It restores the binary, unit and configuration from before the last upgrade. If the old version can read the current database, nothing is lost. Otherwise the backed-up database is restored: the data collected since then remains in `replaced/`, inside the backup, but is no longer in the inventory.

After such a restoration in `sync` mode, events already sent may be sent again with the same identifier, which the [contract](ingestion.md) allows for. Sequence numbers may also be reused: the API then answers `409`, and the probe changes stream and sends a full inventory again.

## Monitoring

- `probe status --json`: code 0 healthy, 4 problem reported, 1 database unreadable or service never started.
- `probe diagnostics`: interfaces, rights, counters and visibility limits, without any secret or device name. Same codes. Also useful when the database is unreadable.

Both run as root or under the `probe` account.

### Codes for the RMM

With `--json`, each element of `problems` and `limits` has `code`, `subject`, `cause` and `message`. **A program reads the first three. `message` is meant for people and may change.** A published code never changes meaning, and new ones may appear. `schema_version` is `2`.

| `code` of a problem | `subject` | `cause` |
|---|---|---|
| `service_never_ran`, `service_stopped`, `service_silent`, `clock_inconsistent` | | |
| `collector_failed` | Collector, for example `capture:eth0` or `directory` | See the [contract](ingestion.md#state-of-the-collectors) |
| `capture_silent`: no frame received | Collector | |
| `events_rejected` | | |
| `disk_full`, `storage_high`, `storage_critical` | | |
| `data_lost` | Kind of loss, see `storage.losses` | |
| `database_unreadable` | | |
| `interface_unusable` | Interface | `missing`, `down`, `unsupported` |
| `file_unusable` | Role of the file | `missing`, `unreadable`, `exposed` (accessible to other accounts), `invalid` |

The role of a file is its configuration key: `sync.client_key`, `directory.password_file`, `snmp:<name>.community_file`, `dhcp_windows.file`. There are also `state_dir` and `enrollment_key`.

| `code` of a limit | `subject` |
|---|---|
| `captured_vlans_only`, `unseen_exchanges`, `no_discovery`, `arp_ipv4_only`, `no_reverse_dns`, `directory_not_presence`, `lease_not_presence`, `identification_contacts` | |
| `segment_unchecked` | Segment |
| `snmp_clear_text`, `throughput_not_capacity` | Target |
| `measured_hours` | Collector, `link:<name>` or `throughput:<name>` |

## Disk space

At most 500 MB by default for `/var/lib/probe`, adjustable with `storage.max_megabytes`. Allow extra room for the two upgrade backups. Retention is detailed in the [README](../README.md). The probe reduces its collection when less than 64 MiB remain on the disk and resumes by itself afterwards.

## Service isolation

Account without privileges, `CAP_NET_RAW` as the only capability, read-only file system except `/var/lib/probe`, filtered system calls, at most 256 MB of memory. This memory limit has no effect if the kernel does not offer the `memory` controller, as seen on a Raspberry Pi 3: `cat /sys/fs/cgroup/cgroup.controllers` must list it. After a configuration error (code 3), systemd does not restart the service. To adapt the unit: `systemctl edit probe.service`.

## Uninstallation

```sh
sudo probe uninstall          # asks to type Y
probe uninstall --yes         # for the RMM, without a question
```

It stops the service, then deletes the files listed in "Files", the customizations of the unit and the `probe` account. **Nothing can be recovered**: neither the identity of the probe nor the results not sent yet. Without a terminal and without `--yes`, it refuses. Codes: 0 removed or not installed, 1 not confirmed or incomplete, 2 usage.

Then delete the machine in the Tailscale console and block the probe in the API: the probe cannot do it. A new installation has a new identity and needs a new key.
