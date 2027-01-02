# Ingestion contract, version 1

Revision of 2027-01-02. The API is developed in a separate project, which holds a copy of this contract: any change is agreed by both teams and made on both sides. The probe initiates every request. The API acknowledges or reports an expected error, and never commands anything.

The client is `internal/syncer`. A reference receiver and a fake HTTPS server are used by the tests: `internal/ingesttest`. The receiver knows a single site, refuses unknown JSON fields on purpose, to reveal a field missing from this document, and does not remember former streams. On these points, this document prevails.

## Request

`POST /v1/probe/batches` over HTTPS, `Content-Type: application/json`, `Content-Encoding: gzip`, one batch per request, port 443. TLS 1.2 at minimum. Only through the private network, see [tailnet.md](tailnet.md).

- **Frequency**: every 5 min, with an offset specific to each probe. Exception: the first request follows the enrollment by about 15 s, so that a person can approve the probe at once. If events remain, the next batches follow at one-second intervals.
- **Size**: at most 500 events and 1 MiB of data before compression. A single larger event forms its own batch. The API should accept 2 MiB uncompressed.
- **Access**: the Tailscale identity of the connection, without a certificate or token. See "Access and identity".
- **Identity**: `probe_uuid` designates the probe, `customer` and `site` say where it is.

| Batch field | Meaning |
|---|---|
| `schema_version` | `1` |
| `probe_uuid` | Permanent UUID of the probe |
| `customer` | Slug of the customer, for example `acme` |
| `site` | Slug of the site, unique within the customer, for example `headquarters` |
| `stream` | Scope of the `seq` numbers, see "Stream" |
| `sent_at` | Time of sending, UTC |
| `public_ip` | Optional. Public address of the probe at the time of sending, see "Public address" |
| `events` | Events, from the oldest to the most recent |

| Event field | Meaning |
|---|---|
| `id` | UUID, identical on each retransmission. **The only deduplication key** |
| `seq` | Increasing number within the stream. **The only ordering criterion**. A gap is not an error |
| `type` | See below |
| `at` | Time of the probe, UTC. May be wrong or go back: do not use it for ordering |
| `data` | Content, depending on the type |

**Unknown JSON fields**, at any level, are accepted and reported in the log of the API, never rejected: a later version of the probe may add some. The same goes for unknown values of a type, state, cause or attribute. An optional value may be absent or `null`: both mean unknown.

## Access and identity

**Access.** The API asks its local Tailscale who owns the source address of the connection (`WhoIs`), and requires `tag:probe` as the only tag. This proves that the machine is one of the MSP's probes, not which one. A new Tailscale identity for a known probe changes nothing; it is only logged.

- The API must see the real Tailscale connection and listen only on its Tailscale address. A proxy or a container network may replace the source address with its own.
- HTTPS remains mandatory: the probe checks the certificate of the API.

**Slugs.** Asked for at installation, kept in the configuration of the probe and sent in each batch. Lowercase ASCII letters, digits and single hyphens between them, 63 characters at most: `^[a-z0-9]+(-[a-z0-9]+)*$`. Customers and sites are declared in the API beforehand, **never created from a batch**. A site may have several probes.

**Attachment.** A person approves each new probe, with its slugs. The API remembers the approved slugs for each `probe_uuid`. Until then nothing is recorded, and the request shows the last slugs received: they can be corrected on the probe before the approval.

| Situation, in the order of the checks | Answer |
|---|---|
| `WhoIs` unavailable | `503` |
| Machine not identified, or without `tag:probe` as its only tag | `403` |
| Unreadable batch, unsupported version, `probe_uuid` or slug missing or malformed | `400` |
| Probe blocked by a person | `403` |
| Unknown customer, or unknown site for this customer | `503` with `Retry-After: 300`, reported for correction |
| Known probe with other slugs | `503` with `Retry-After: 300`, until a person approves the change |
| New probe with known slugs | `503` with `Retry-After: 300`, until a person approves |
| Known probe, same slugs | Processed |

A "known" probe is one that a person has approved. A probe that a person rejects is blocked.

A `503` records no event: the data waits on the probe. **A `503` has `Retry-After` only when it waits for a person**: the probe then reports `pending` with the cause `approval`, not a failure. Without it, the API is unavailable.

**Accepted limit**: the customer is declared by the probe, not proven. A new probe configured with the slugs of another existing customer is only stopped by the person who approves it, and a compromised probe can claim the `probe_uuid` and slugs of another one if it knows them.

## Public address

The connection only shows the Tailscale address of the probe. Before each series of batches, the probe therefore asks the Tailscale relays which address they see, and declares it in the batch: `"public_ip": {"v4": "203.0.113.7", "v6": "2001:db8::7"}`.

- **Optional**: `public_ip`, `v4` and `v6` may each be absent or `null`, which means unknown, for example where the site blocks UDP. The API then keeps the last known value of this family, with its date. The probe never repeats an old value.
- **Per probe**: attach the address to the `probe_uuid`. A site may have several probes, with different addresses.
- **Date**: time of reception by the API, because the clock of the probe may be wrong. Record the changes, not one line per batch.
- **Before the approval**: show the address with the request, as for the slugs. Record it for the site only once the probe is approved.
- **Batches sent again**: the address describes the request, not its events. Use it even if all the events are already known, but not if the whole batch is refused (`400`, `409`, `413`).
- **Never a `400` because of this field**: ignore an invalid value and report it in the log of the API. An address that is not public (private, loopback, link-local, `100.64.0.0/10`) or of the wrong family is invalid. A `400` would block everything the probe sends.
- **Customer data**: never write the address in the logs, even an invalid one. Name only the probe and the reason.
- **Declared, not proven**: never use it to authenticate a probe, attach it to a customer, match sites or open a firewall automatically. Several sites may share one address (CGNAT).
- `v4` is the address of the Internet access of the site. `v6` is usually that of the probe itself. Only public addresses are sent. With several Internet accesses or a VPN, this is the exit of the UDP traffic of the probe, which may differ from that of the web.

## Events

| Type | Content | Sent |
|---|---|---|
| `device_changed` | Full state of a device, which replaces the previous one | On each change |
| `device_new` | First presence of a device on the LAN | Once per device |
| `device_merged` | `device` and `into` are considered the same device, for the reason given by `rule` | On the merge |
| `link_window` | Measurements of a link over a period, see [measurements.md](measurements.md) | Every hour per link, and as soon as its verdict changes. Nothing outside its hours |
| `snmp_sample` | Read of a configured SNMP device, see [measurements.md](measurements.md#snmp-samples) | Every 5 min per device, by default |
| `throughput` | Optional throughput test, see [measurements.md](measurements.md#observed-application-throughput) | Once a day per target, by default |
| `health` | State of the probe and its collectors | Every 5 min and on shutdown |
| `snapshot_page` | Page of the full inventory | Once a day |

A mere confirmation of presence is not a change. As long as a device is `recent`, its `last_seen` date is updated on the API side only by another change or by the daily inventory. When it stops being recent, the event carries its exact last date.

A device already known locally when sync is enabled arrives through the full inventory, without `device_new`.

```json
{
  "schema_version": 1,
  "probe_uuid": "5f0c7f0a-3d56-4c53-9d0b-0d1f2a3b4c5d",
  "customer": "acme",
  "site": "headquarters",
  "stream": "0b7e4a52-8f0e-4d0e-a1f5-6a7b8c9d0e1f",
  "sent_at": "2026-01-02T08:05:03Z",
  "public_ip": {"v4": "203.0.113.7", "v6": "2001:db8::7"},
  "events": [
    {
      "id": "11111111-1111-4111-8111-111111111111",
      "seq": 41,
      "type": "device_changed",
      "at": "2026-01-02T08:04:10Z",
      "data": {
        "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "type": "printer",
        "state": "recent",
        "first_seen": "2026-01-02T08:04:02Z",
        "last_seen": "2026-01-02T08:04:09Z",
        "documented_at": null,
        "interfaces": [{"mac": "00:11:22:00:00:0b", "private": false, "shared": false}],
        "addresses": [{"ip": "192.168.1.20", "segment": "eth0", "conflict": false}],
        "external_ids": [],
        "attributes": {
          "name": {
            "value": "printer",
            "source": "mdns",
            "confidence": "medium",
            "rule": "mdns-host",
            "observed_at": "2026-01-02T08:04:09Z",
            "conflicts": [{"value": "reception", "source": "dns", "confidence": "low"}]
          },
          "type": {
            "value": "printer",
            "source": "mdns",
            "confidence": "medium",
            "rule": "ipp-queue",
            "observed_at": "2026-01-02T08:04:09Z"
          }
        },
        "roles": [],
        "services": ["_ipp._tcp"],
        "truncated": false
      }
    },
    {
      "id": "22222222-2222-4222-8222-222222222222",
      "seq": 42,
      "type": "device_new",
      "at": "2026-01-02T08:04:02Z",
      "data": {"device": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "first_seen": "2026-01-02T08:04:02Z"}
    },
    {
      "id": "33333333-3333-4333-8333-333333333333",
      "seq": 43,
      "type": "device_merged",
      "at": "2026-01-02T08:04:40Z",
      "data": {"device": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "into": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "rule": "private_mac_rotation"}
    },
    {
      "id": "44444444-4444-4444-8444-444444444444",
      "seq": 44,
      "type": "link_window",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "link": "box",
        "path": "lan",
        "protocol": "icmp",
        "target": "192.168.1.1",
        "start": "2026-01-02T08:00:00Z",
        "end": "2026-01-02T08:05:00Z",
        "complete": true,
        "planned": 10,
        "sent": 10,
        "received": 9,
        "expired": 1,
        "failed": 0,
        "not_done": 0,
        "unanswered_ratio": 0.1,
        "rtt": {"min_ns": 410000, "median_ns": 520000, "p95_ns": 1900000, "max_ns": 1900000, "variation_ns": 180000},
        "causes": {"timeout": 1},
        "verdict": "partial"
      }
    },
    {
      "id": "77777777-7777-4777-8777-777777777777",
      "seq": 45,
      "type": "snmp_sample",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "target": "switch-floor-1",
        "address": "192.168.1.2",
        "mac": "00:11:22:00:00:0c",
        "at": "2026-01-02T08:04:58Z",
        "answered": true,
        "uptime_s": 864000,
        "restarted": false,
        "elapsed_ms": 300020,
        "interfaces": [
          {
            "index": 1,
            "name": "Gi0/1",
            "status": "up",
            "speed_bps": 1000000000,
            "in_octets": 48213377,
            "out_octets": 9120045,
            "in_errors": 0,
            "out_errors": 0,
            "in_discards": 0,
            "out_discards": 12
          }
        ],
        "truncated": false
      }
    },
    {
      "id": "88888888-8888-4888-8888-888888888888",
      "seq": 46,
      "type": "throughput",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "target": "internet",
        "path": "internet",
        "url": "https://speed.example.com/100MB.bin",
        "at": "2026-01-02T08:04:41Z",
        "bytes": 50000000,
        "duration_ms": 4310,
        "mbit_s": 92.8,
        "end": "max_bytes",
        "cached": false
      }
    },
    {
      "id": "55555555-5555-4555-8555-555555555555",
      "seq": 47,
      "type": "health",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "service": {
          "version": "0.1.0",
          "started_at": "2026-01-02T07:00:00Z",
          "machine_uptime_at_start_s": 18,
          "heartbeat_at": "2026-01-02T08:05:02Z",
          "stopped_at": null,
          "frames": 12891,
          "rejected": 0,
          "lost": 0
        },
        "collectors": [
          {"name": "capture:eth0", "state": "healthy", "since": "2026-01-02T07:00:00Z", "last_success": "2026-01-02T08:05:01Z"},
          {"name": "link:headquarters", "state": "unreachable", "cause": "interface", "since": "2026-01-02T08:01:00Z", "last_success": null}
        ],
        "queue": {"pending": 4, "rejected": 0},
        "storage": {
          "level": "high",
          "disk_full": false,
          "used_bytes": 335000000,
          "limit_bytes": 440000000,
          "losses": [{"kind": "precision", "count": 1440, "last_at": "2026-01-02T08:00:02Z"}]
        }
      }
    }
  ]
}
```

### Stops of the service

- `stopped_at` is saved on each clean stop: service, upgrade or machine. It is sent **after the next start**, before the first `health` of the new run: process the whole batch, in `seq` order, before concluding.
- A new `started_at` without `stopped_at` for the previous run means a **probable** abrupt stop. Compare `started_at` by difference: the date may go back. If the probe cannot write to its disk, a clean stop is not saved.
- `machine_uptime_at_start_s`: optional, integer. Seconds elapsed between the start of the machine and that of the service. Absent or null if unknown, never zero by default.

### State of the collectors

- `state`: `healthy`, `partial`, `unreachable`, `denied`, `disabled`, `pending`. `since` dates the last change of `state` or `cause`.
- `cause`: stable code, absent if the collector is healthy or if the cause is not known. For `link:` and `throughput:`, these are the causes in [measurements.md](measurements.md#causes).

| `cause` | Meaning |
|---|---|
| `permission` | Missing `CAP_NET_RAW` capability, or insufficient read access for the account |
| `credentials` | Account, password, token, probe certificate or enrollment key refused |
| `file` | File missing, unreadable, too open or invalid |
| `interface` | Interface missing, down, not Ethernet or without an address in the segment |
| `timeout`, `refused`, `reset`, `no_route`, `unreachable` | Network failure |
| `resolution` | The DNS server gives no valid answer |
| `certificate`, `tls` | Server certificate refused, TLS failure |
| `protocol`, `http_<status>`, `redirect` | Unreadable or unexpected answer, HTTP status, redirect refused |
| `limit` | Limit of the probe or the server reached: truncated result |
| `not_found` | Item unknown to the server: `base_dn`, API absent from the private network |
| `empty`, `incomplete`, `outdated` | Nothing usable, a part is missing, data too old |
| `not_enrolled`, `approval`, `revoked` | Probe not enrolled, waiting for approval (in Tailscale, or in the API if `state` is `pending`), Tailscale identity revoked or expired |
| `schedule` | With the state `disabled`: link or `identification` outside its configured hours. The silence is expected, this is not a failure |
| `local` | Other problem of the probe or its machine |

**A published code never changes meaning, but new codes may appear.** When faced with an unknown code, the receiver relies on `state`. The readable detail is not sent, because it may contain paths or addresses of the site: `probe status` shows it locally.

### Grouped measurements and storage

- A `link_window` that has `merged` groups this number of successive periods of 5 min. This is the ordinary case for a stable link, see [measurements.md](measurements.md#grouping-before-sending), and also happens for lack of space on the probe. Counters, minimum and maximum are exact. `median_ns` is the median of the medians, `p95_ns` the highest of the p95 values, and `variation_ns` is absent.
- **Do not conclude from the absence of `link_window` before more than an hour**, nor while the collector `link:<name>` is `disabled`.
- **It replaces the periods of the same link, path, protocol and target between `start` and `end`**: some may have been received without the acknowledgment reaching the probe.
- `storage.losses` counts what the probe has sacrificed since its installation: `link_window`, `snmp_sample`, `throughput`, `health`, `device_state` (followed by a full inventory), `local_measure`, `observation`, `precision`. `level` is `normal`, `high` or `critical`.

### SNMP sample

- `snmp_sample`: one read of a configured device. Fields and causes: see [measurements.md](measurements.md#snmp-samples). `mac` makes it possible to find the device in the inventory; it is absent as long as nothing reliable identifies it.
- Counters are **differences** over `elapsed_ms`, not cumulative values. An absent counter is unknown, never zero.
- An interface absent from the list was not up at the time of the sample, unless `truncated` is `true`.
- At most 256 interfaces per sample.
- `printer` and `ups` are present only for a printer or a UPS. At most 32 supplies.

### Throughput test

- `mbit_s` describes a download, not the capacity of the link. **Absent if unknown, never zero**: `cause` says why.
- Fields, ends and causes: see [measurements.md](measurements.md#observed-application-throughput).

### Merge

- `device` is the entry that disappears, `into` the one that stays: always the one that the probe created first. After a change of private MAC, `device` is therefore the new entry and `into` the former one, which keeps its UUID.
- `rule`, optional string, says why:

| `rule` | Meaning |
|---|---|
| `strong_identifier` | An observation carrying a strong identifier, such as `ad_object_guid`, linked both entries |
| `private_mac_rotation` | **Deduced, not proven**: a private MAC replaced another one, with the same precise name, at least two announced services in common and the same IPv4 address, taken within an hour after the former MAC fell silent |
| Absent | Merge made by a version of the probe without this field: `strong_identifier` |

- A later version may add values: treat an unknown one as a deduced merge.
- A merge is final: the probe never cancels one. The former private MAC stays in `interfaces` until it has been absent for 14 days.

### State of a device

- `type`, `state`, attributes, confidence and conflicts: same meanings as in `probe inventory --json`, see the [README](../README.md). `unknown` and `undetermined` are normal results, to be kept as they are.
- `addresses`: addresses used in the 24 h before `last_seen` and not taken over by another device.
- `segment` of an interface: present only for a private MAC.
- `serial_number`, `switch_port`, `vlan` and `neighbor_addresses` (comma-separated addresses) come from devices read through SNMP. `neighbor_addresses` is what a router remembered: do not confuse it with `addresses`, observed on the LAN.
- `ssh_banner`, `http_server`, `http_title`, `http_realm`, `smb_build` and `rdp_security` come from the optional [identification](../README.md#identification), with the sources `ssh`, `ipp`, `http`, `smb` and `rdp`. They are texts chosen by the device, of 120 bytes at most: untrusted, and to be escaped before display.
- `truncated`: a list exceeded its limit (16 interfaces or addresses, 32 services). The rest is omitted.
- Service instance names are not sent, because they often contain a person's name. The name announced by a device is sent, and may also contain one.
- `services` contains DNS-SD types (`_ipp._tcp`) and UPnP device types (`upnp:InternetGatewayDevice`). Accept unknown types and attributes: a later version of the probe may add some.
- A MAC, an IP or a name may be found at several customers: never match two devices from different probes on this criterion alone.

### Full inventory

```json
{
  "schema_version": 1,
  "probe_uuid": "5f0c7f0a-3d56-4c53-9d0b-0d1f2a3b4c5d",
  "customer": "acme",
  "site": "headquarters",
  "stream": "0b7e4a52-8f0e-4d0e-a1f5-6a7b8c9d0e1f",
  "sent_at": "2026-01-02T08:10:03Z",
  "events": [
    {
      "id": "66666666-6666-4666-8666-666666666666",
      "seq": 48,
      "type": "snapshot_page",
      "at": "2026-01-02T08:10:01Z",
      "data": {
        "snapshot": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "page": 1,
        "pages": 1,
        "devices": [
          {
            "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "type": "unknown",
            "state": "undetermined",
            "first_seen": "2026-01-02T08:04:02Z",
            "last_seen": "2026-01-02T08:04:09Z",
            "documented_at": null,
            "interfaces": [{"mac": "02:11:22:00:00:0b", "private": true, "segment": "eth0", "shared": false}],
            "addresses": [],
            "external_ids": [{"kind": "ad_object_guid", "value": "f3b0c442-98fc-4c14-9afb-f4c8996fb924"}],
            "attributes": {},
            "roles": [],
            "services": [],
            "truncated": false
          }
        ]
      }
    }
  ]
}
```

- 100 devices and about 128 KiB per page. The pages of one `snapshot` have consecutive `seq` numbers and may arrive in several batches.
- **An incomplete inventory authorizes no deletion.** The devices of the received pages can be used immediately.
- Once pages 1 to `pages` have been received, a device absent from all of them and whose last known state has a `seq` lower than that of page 1 no longer exists for the probe. Archiving it rather than erasing it is recommended.
- The probe does not prepare a new inventory until the previous one is fully acknowledged.

## Reception rules

1. **Deduplication**: an `id` already processed is acknowledged again, without any other effect. Keep the `id` values for at least 30 days.
2. **Disorder**: for a device, ignore (but acknowledge) a state whose `seq` is lower than or equal to the last one applied or to that of its merge, or lower than page 1 of the last complete inventory. The same principle applies to `health`.
3. **Merge**: `device` disappears in favor of `into`. Attach its history, because its UUID may already have been recorded.
4. **Stream**: `seq` numbers are only comparable within one `stream` of one probe. When a new stream arrives, consider all known states of this probe as older. The probe changes stream when its database has been restored from a backup, then sends a full inventory.
5. **Former stream**: remember the streams already replaced. A late batch from one of them is acknowledged but no longer changes the current state (`device_changed`, `device_merged`, `snapshot_page`, `health`), and does not become the current stream again. Measurements and `device_new` are recorded normally.
6. **One batch at a time per probe**: the probe gives up after one minute and sends again, while the API may still be processing the first request. Process the batches of one `probe_uuid` one after the other.
7. **Acknowledgment**: acknowledge an event only after recording it durably. The probe erases it immediately.

## Response

`200`, `Content-Type: application/json`, without compression, with the result per event:

```json
{
  "schema_version": 1,
  "accepted": ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"],
  "rejected": [{"id": "33333333-3333-4333-8333-333333333333", "code": "invalid"}]
}
```

- An event that is not listed stays in the queue and will be sent again: partial acknowledgment is therefore allowed. The probe then waits for the next periodic send. A response that lists no event is treated as a failure.
- `rejected` is final: the event is isolated on the probe, reported by `probe status` and never sent again. Accepted codes: `invalid`, `unsupported_type`, `too_large`. For a temporary problem, do not list the event. An unknown event type gives `unsupported_type`: **update the API before the probes**, otherwise these events are lost.
- The probe refuses as a whole, without erasing anything, a response that lists an event that was not sent or the same one twice, or that contains an unknown code, or an unknown or repeated field. A response can therefore carry neither command, nor URL, nor configuration.
- Maximum size: 128 KiB.

Errors concerning the whole request, without anything erased on the probe side:

| Status | Meaning | Behavior of the probe |
|---|---|---|
| `400` | Unreadable batch, `Content-Type` other than `application/json`, no gzip, unsupported version, `probe_uuid` or slug missing or malformed | Fault reported, new attempt after one hour |
| `401`, `403` | Access refused, or probe blocked | Fault reported. New attempt after 6 h, on restart, or within 5 min if the credential files change, if there are any |
| `409` | The stream contains `seq` numbers already used by other events | New stream, new attempt after 30 s, or later if other failures came just before, then full inventory |
| `413` | Batch too large, or more than 500 events | Batches half the size. An event refused alone is isolated, like a `too_large` rejection, one per attempt |
| `429`, `503` | Rate limiting, unavailability, or probe or slugs waiting for a person | `Retry-After` respected, between 30 s and one hour. If absent, as below |
| Other, including any redirect | Unexpected | New attempt after 30 s, delay doubled on each failure up to one hour |

Each delay is randomly extended by up to a quarter, so that the probes do not all come back together. A request without a complete response is abandoned after one minute. A client certificate refused during the TLS negotiation is treated as a `401`, or as a simple disconnection if the connection closes before the probe reads the refusal. A `401` or `403` therefore gives a more reliable diagnosis.

The API should answer `409` if a `seq` already processed in the current stream, accepted or rejected, arrives with another `id`.

## Volumes

Measured with synthetic data, more regular and therefore better compressed than real data:

| Content | Raw | Compressed |
|---|---|---|
| Ordinary batch: health and 10 links | 5.6 KB | 0.9 KB |
| Full inventory of 1,000 devices, 10 pages | 512 KB | 35 KB |

For 1,000 well-spread probes: 3 to 4 requests per second on average. After an API failure, each probe drains its queue in successive batches. One day of failure represents about 530 events per probe with 10 stable links, or 2 batches, therefore 2,000 requests for 1,000 probes. At worst, if each link changes verdict every 5 min: about 3,200 events, or 7 batches. The API can spread this recovery with `429` and `Retry-After`.
