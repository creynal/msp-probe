# Technician guide

Install, check and troubleshoot a probe at a customer site. For details: [operations.md](operations.md) (RMM), [tailnet.md](tailnet.md) (private network), [README](../README.md) (all configuration keys).

> **This version is not ready for production.** Pilot sites only. Started only once on ARM64, never tried on a Raspberry Pi, see [qualification.md](qualification.md#open-checks).

## In short

The probe is a small Linux service, one per site. It:

- **listens** to the local network and keeps the device inventory;
- **measures**, if you configure it, the quality of a few links;
- **sends**, if you configure it, its results to the API of the MSP through Tailscale.

It needs no access to the box, the switch or the workstations. It has neither a web page nor remote access: everything is done from the command line on the machine.

## Before you leave

- [ ] A **64-bit Debian or Ubuntu machine with systemd**, always on. Tried on Debian 13 only.
- [ ] An **Ethernet port on the network to inventory**. The probe sees only the VLAN of its port.
- [ ] Root access (`sudo`), 2 GB of free disk space and a **correct clock** (`timedatectl`).
- [ ] The `probe-<version>.tar.gz` archive, its checksum and signature, verified according to the MSP's procedure.
- [ ] The customer's agreement to listening on their network.

If the site sends to the API, also prepare:

- [ ] The full name of the API, for example `ingest.example.ts.net`.
- [ ] The **slugs of the customer and of the site**, exactly as declared in the API, for example `acme` and `headquarters`.
- [ ] A **single-use**, non-ephemeral `tskey-auth-…` Tailscale key, with the `tag:probe` tag.
- [ ] Outgoing HTTPS to the Internet. UDP is useful but not mandatory.

## Installing with the script

On the machine, in a terminal:

```sh
sudo bash -c "$(curl -fsSL https://github.com/creynal/msp-probe/releases/latest/download/install.sh)"
```

1. Prepare the Tailscale key: console, Settings, Keys.
2. Answer the questions. `Enter` accepts the value in brackets. **Check the interface and the network**: they must be those of the customer.
3. Paste the Tailscale key when asked. It is not shown.
4. **Read the settings again before confirming**: with the slugs of another customer, the results would be recorded under that customer.
5. Wait for `Installation OK`, then follow the lines shown: approve the probe in the Tailscale console, **then** in the MSP console. The request appears there about one to two minutes after the first approval.
6. `sudo probe status` must then say `Sync: last success … ago`, within 10 minutes.

To see the result without installing, or to install without sending anything: add `probe-install --dry-run`, or `probe-install --mode local`, at the end of the command. All the options are in [operations.md](operations.md#installation-script). If the script succeeds, go to [Check](#5-check-after-2-minutes).

## Installing by hand

### 1. Choose the program

```sh
sha256sum -c probe-1.0.0.tar.gz.sha256
tar -xzf probe-1.0.0.tar.gz && cd probe-1.0.0
sha256sum -c --quiet SHA256SUMS && uname -m
```

| `uname -m` | Program |
|---|---|
| `x86_64` | `probe-linux-amd64` |
| `aarch64` | `probe-linux-arm64` |

Any other answer: unsupported machine. The rest of this guide uses `probe-linux-amd64` as an example.

### 2. Note the interface and the network

```sh
ip -br addr
```

Example: `enp3s0  UP  192.168.1.40/24`. The interface is `enp3s0`, the network `192.168.1.0/24`. Do not take `lo`, `docker0`, `tailscale0` or a VPN interface.

### 3. Write the configuration

```sh
cp examples/box-only.toml site.toml
nano site.toml
./probe-linux-amd64 check-config --config site.toml
```

The minimum:

```toml
mode = "local"

[inventory]
interfaces = ["enp3s0"]
segments = ["192.168.1.0/24"]
```

`check-config` reports any typing error. **It does not check that the interface exists.** Start in `local` mode, even if the site must send its results.

### 4. Install and start

```sh
sudo ./probe-linux-amd64 install --config site.toml
sudo systemctl start probe.service
```

### 5. Check, after 2 minutes

```sh
sudo probe status
sudo probe diagnostics
```

- [ ] The first line says `Status: healthy`.
- [ ] `capture enp3s0: healthy`.
- [ ] The number of received frames increases from one command to the next.
- [ ] The `Devices` line counts at least one recent device. The rest appears over the hours.

`partially covered, silent devices invisible` is **normal** when only listening.

## Enabling sync

1. In `site.toml`, replace `mode = "local"` with `mode = "sync"`.

2. Install this configuration and answer the three questions: full name of the API, customer, site.

   ```sh
   sudo probe install --config site.toml
   ```

   **Read the last line again**: `Sync: customer acme, site headquarters, API ingest.example.ts.net`. With the slugs of another customer, the results would be recorded under that customer. To correct, run the command again with a corrected `site.toml` or new answers, then restart the service. Before the probe is approved in the API, nothing else is needed. Afterwards, someone must also approve the change.

   The answers are in `/etc/probe/config.toml`, not in `site.toml`. To avoid the questions next time, add them to `site.toml`:

   ```toml
   [sync]
   host = "ingest.example.ts.net"
   customer = "acme"
   site = "headquarters"
   ```

3. Deliver the Tailscale key: run the command, paste the key, `Enter`, then `Ctrl+D`. This way it does not stay in the shell history. Never send the key by email or chat, and never put it in a ticket.

   ```sh
   sudo install -o probe -g probe -m 0600 /dev/stdin /var/lib/probe/enroll.key
   ```

4. Restart, then check after 5 to 10 minutes:

   ```sh
   sudo systemctl restart probe.service
   sudo probe status
   ```

   It first says only `Waiting for approval in the API: customer acme, site headquarters`: this is normal for a new probe. **Nothing reaches the API before someone approves it there**, after checking the customer and the site. The results wait on the probe. Less than 10 minutes after the approval, the last line must say `Sync: last success … ago`. The Tailscale key is deleted from the disk after enrollment.

5. Erase the copies of the key left on the machine and on your workstation.

## Measuring links

Add one block per target in `site.toml`. Other examples: [links.toml](../examples/links.toml).

```toml
[[links]]
name = "box"
path = "lan"
protocol = "icmp"
target = "192.168.1.1"
```

To measure less often, or only when people work, add `every`, `hours` and `days` to the block, and `timezone` at the top of the file, before the first `[section]`:

```toml
timezone = "Europe/Paris"

[[links]]
# ...
every = "1m"
hours = "07:30-19:00"
days = ["mon", "tue", "wed", "thu", "fri"]
```

Outside these hours, a failure is not seen. `probe status` then shows `outside its hours`.

`path` is `lan`, `inter_vlan`, `vpn` or `internet`. Only target what belongs to the customer or the MSP, or is authorized. The [throughput test](../examples/throughput.toml) uses the customer's link: enable it only with their agreement.

## Everyday tasks

| Need | Command |
|---|---|
| State of the probe | `sudo probe status` |
| Installed configuration | `sudo probe show-conf` |
| Rights, interfaces, counters | `sudo probe diagnostics` |
| List of devices | `sudo probe inventory --table` |
| Full inventory | `sudo probe inventory --json` |
| Log | `sudo journalctl -u probe.service -n 50` |
| Stop, start | `sudo systemctl stop probe.service`, then `start` |
| Version | `probe version` |

**Changing the configuration**: edit `site.toml`, then:

```sh
probe check-config --config site.toml && sudo probe install --config site.toml && sudo systemctl restart probe.service
```

The table shows recent devices first. The state of each one is in the JSON:

| State of a device | Meaning |
|---|---|
| `recent` | Seen less than 15 min ago |
| `stale` | Seen before, absent since |
| `external` | Known from another source (DHCP, AD, SNMP), not necessarily present |
| `undetermined` | The probe has not listened enough to conclude |

`unknown` is a normal answer: the probe does not guess.

## Upgrading and rolling back

Usually through the RMM. By hand, from the folder of the new archive:

```sh
sudo deploy/probe-rmm.sh upgrade ./probe-linux-amd64 <checksum read from SHA256SUMS>
sudo deploy/probe-rmm.sh rollback     # only if there is a problem
```

| Code (`echo $?`) | What to do |
|---|---|
| 0 | Check `probe status` |
| 1 | The old version is running again. Pass on the message shown |
| 2 | Nothing has changed. Correct the cause shown |
| 3 | **Delete nothing**, escalate with the message, which gives the backup |

A rollback may remove from the inventory what was collected since the upgrade.

## Troubleshooting

Always start with `sudo probe status`: problems are listed under `Status: degraded`.

### Service

| Message | What to do |
|---|---|
| `the service has not recorded anything yet` | `systemctl start probe.service`, then read the log |
| `service stopped for …` | Restart it |
| `no heartbeat from the service for …` | Read the log, then restart |
| `inconsistent clock` | Correct the time of the machine |
| The service stops immediately, code 3 | Configuration rejected: `sudo probe check-config --config /etc/probe/config.toml` |
| `disk almost full` | Free some space **outside** `/var/lib/probe` |

### Listening and inventory

| Finding | What to do |
|---|---|
| `interface …: not found` | Correct the name with `ip -br addr` |
| `interface …: down`, or `capture …: unreachable` | Check the cable and the switch port |
| `no frame received for …` | Cable, wrong VLAN, or wrong interface |
| `invisible, no device seen recently` | The declared network is not that of the port |
| Devices remain `unknown` | Normal without an announcement. `[identification]` may help, **only after** the [procedure](operations.md#enabling-identification) with the security team |
| Devices are missing | Another VLAN, isolated Wi-Fi, or silent device with a fixed address. Wait 24 h, then see ARP discovery in [verification.toml](../examples/verification.toml), **with the agreement of the security team** |
| A phone appears several times | Normal: it changes its MAC address to protect privacy |

### Sync

| Message | What to do |
|---|---|
| `probe not enrolled` | Deliver a Tailscale key (step 3) |
| `enrollment key refused` or `no answer to the enrollment` | Key expired or already used, or Internet blocked. Create a new one |
| `probe waiting for approval in the Tailscale console` | Approve it in the Tailscale console |
| `Tailscale identity revoked or expired` | Ask whether this is intended. Otherwise, new key |
| `API unreachable`, `private network unreachable` | Check Internet access and `sync.host`, then ask whether the API is down |
| `Waiting for approval in the API` | Not a failure, and no alert. Have the probe, or its change of customer or site, approved in the API. If it lasts, compare the slugs in `/etc/probe/config.toml` with those declared in the API |
| `API unavailable` | The API is down |
| `API certificate refused` | Time of the machine, then escalate. **Never bypass it** |
| `authentication refused`, `probe certificate refused`, `unusable credentials` | Probe blocked in the API, or machine without the right tag: ask whether this is intended. Once corrected, restart the service. If the configuration names a certificate or a token: expired, revoked, or incorrect file permissions |

Nothing is lost during a failure: the results wait on the probe. It retries by itself, after about one hour at the latest, or within 5 min after a restart.

### Links

| Display | Meaning |
|---|---|
| `good` | The target answers |
| `partial answers` | Some answers are missing: busy or unstable link |
| `no answer` | Target off **or ping filtered**: try another target before concluding that there is an outage |
| `failing` | The target answers with an error, whose cause is shown |
| `not measured` | Problem on the probe, not on the link |

## Escalating

Attach to the ticket:

```sh
probe version
sudo probe status
sudo probe diagnostics
sudo journalctl -u probe.service --since "2 hours ago"
```

These outputs contain neither secrets nor device names, but the diagnostics mention the networks of the site. **Do not attach** `probe inventory`, `/etc/probe` or `/var/lib/probe`: they contain customer data or secrets.

## Never do this

- **Clone or copy a machine** on which the probe has already started, or copy `/var/lib/probe` to another one: two probes would have the same identity.
- **Delete `/var/lib/probe`** to "start afresh": the probe loses its identity, its inventory and what it has not sent yet.
- **Run the probe as root**, extend its rights or open a port to it.
- **Reuse** a key, certificate or token from another probe.

## Removing a probe

1. Check that its data is no longer useful: everything is deleted, without any way back.
2. Run `sudo probe uninstall`, and type `Y` to confirm.
3. Delete the machine in the Tailscale console, then have the probe blocked in the MSP console.
