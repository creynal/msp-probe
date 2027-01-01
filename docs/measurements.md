# Link quality measurements

Conventions of the measurements and their aggregates, applied by `internal/measure` and recorded in the `link_metrics` table. SNMP samples and throughput tests are described at the end.

## What is measured

| Protocol | Measurement | Valid answer |
|---|---|---|
| `icmp` | One 40-byte echo request, IPv4 or IPv6 | Identical echo from the target |
| `dns` | One A question over UDP, without retry | Response without error. An unknown name is a failure |
| `https` | One full GET request: resolution, connection, TLS, headers. New connection each time | Status 200 to 399, valid certificate |

For HTTPS, only the first reachable address is used, IPv4 first. Trying others would hide a failure.

Each target has its own schedule, with a random offset on each start to spread the sends between targets and between sites. A measurement more than 2 s late is dropped and counted as `not_done`.

### Causes

| Result | Causes |
|---|---|
| `not_done` | `permission`, `interface` (missing or down), `no_route`, `forbidden` (forbidden destination), `local` |
| `expired` | `timeout` |
| `failed` | `unreachable` (reported by a router or by the machine), `refused`, `reset`, `resolution` (HTTPS name), `certificate`, `tls`, `protocol`, `http_<status>`, `nxdomain`, `servfail`, `dns_error` |

An address absent from the LAN is reported as `unreachable` by the machine only after about 3 s. With the default ICMP timeout of 2 s, it therefore gives `timeout`, like a target that filters ICMP.

Limits: `resolution` counts as a failure of the HTTPS link, even if only the resolver of the machine is at fault. A measurement blocked without a cause, for example by a frozen process, is `not_done` without an entry in `causes`.

## Windows

- A window lasts 5 min and starts at a multiple of 5 min in UTC. Daylight saving changes therefore have no effect.
- With `every` above 5 min, some windows have no scheduled measurement. They are never sent alone.
- **Outside `hours` and `days`**, there is neither measurement nor window. Since these periods are multiples of 5 min, a window is entirely inside or outside. They follow the local time of `timezone`, including daylight saving changes: an hour that happens twice is measured twice.
- `complete` is `false` if the window is partial: start, shutdown or clock jump. `start` and `end` then give the period actually covered.
- A measurement belongs to the window of its scheduled time, even if the answer arrives after the end.
- **Clock corrected by more than 2 s**, or machine suspended: the current window stops at the last known instant and another starts at the new time. After the clock is set back, two windows may therefore cover the same UTC time. Below 2 s, the correction is ignored.

## Grouping before sending

The probe keeps every window in `link_metrics`, but groups them for the API, per link and per hour in UTC:

- **Same verdict**: one event at the end of the hour, with `merged` if it groups several windows.
- **Verdict different from that of the previous window**: what was waiting is sent, then the new window alone, with the next batch. The start and the end of a failure are therefore known without waiting for the end of the hour.
- **Gap, clock change, other target**: the group stops there. It is sent at the end of its hour at the latest, or after the next start.

In a group, counters, minimum and maximum are exact. `median_ns` is the median of the medians, `p95_ns` the highest of the p95 values, and `variation_ns` is absent. A loss rate that varies without the verdict changing, for example `partial` all along, is only known as an average over the group.

## Counters

| Field | Meaning |
|---|---|
| `planned` | Measurements scheduled during the covered period |
| `sent` | Measurements actually sent: `received + expired + failed` |
| `received` | Valid answers from the target |
| `expired` | Sent, without an answer in time |
| `failed` | Sent, with an explicit failure: refusal, invalid certificate, unexpected status |
| `not_done` | Scheduled but not sent: local problem or blocked probe. Says nothing about the link |
| `causes` | Number of occurrences per cause of failure or of not being done |

`unanswered_ratio` = (`sent` − `received`) / `sent`, from 0 to 1. For ICMP, this is the loss rate. It is based on what was actually sent and is **absent if nothing was sent**: the loss is then unknown, not zero.

## Response times

Computed on valid answers only, in nanoseconds. `rtt` is **absent without a valid answer**.

- `median_ns`: middle value, or mean of the two middle values if their number is even.
- `p95_ns`: nearest rank, ⌈0.95 × n⌉. It is therefore always a measured value. With 10 measurements per window, it equals the maximum.
- `variation_ns`: mean of the absolute differences between successive valid answers, in scheduled order. A lost measurement is skipped. Absent with fewer than two answers.

## Verdict

| Value | Meaning |
|---|---|
| `ok` | All measurements sent received a valid answer |
| `partial` | Only some of them |
| `no_answer` | Complete silence: target off, path cut **or ICMP filtered** |
| `failing` | No valid answer, and at least one explicit failure |
| `not_measured` | Nothing was sent: collection failure |

A verdict concerns only its target. No general outage can be deduced from it.

## SNMP samples

Recorded in the `snmp_metrics` table and sent as `snmp_sample` events. One sample per read, every 5 min by default.

| Field | Meaning |
|---|---|
| `answered` | The device answered. Otherwise `cause`: `timeout`, `refused` (nothing listens on the port), `credentials` (account refused), `permission` (insufficient read access), `file` (unusable secret file), `protocol` (unreadable answer or error), `limit`, `local` |
| `uptime_s` | Announced uptime. Restarts from zero after 497 days, without this being a restart |
| `restarted` | The device, or its SNMP agent, has restarted since the previous read. After a start of the probe, the last saved answer is used: `true` only if `uptime_s` went back and the 497 days cannot explain it |
| `elapsed_ms` | Duration covered by the counters, according to the clock of the device. Absent on the first read and after a restart |
| `interfaces` | Interfaces that are up, and those that have just changed state. Loopback excluded |
| `truncated` | More than 512 interfaces read, or 256 to send |

**Printer** (`printer`, if the device is one): `status`, `errors` (for example `low_toner`, `no_paper`, `door_open`), `pages_total` since manufacture, and `supplies`. `percent` is what remains, including the free space of a waste container (`receptacle`). It is absent if the printer cannot measure it.

**UPS** (`ups`): `output` (`mains`, `battery`, `bypass`…), `battery` (`normal`, `low`, `depleted`), and, if provided, `charge_percent`, `load_percent` (first phase), `remaining_min`, `on_battery_s`, `alarms`.

During the suspension that follows a refused account, there is no sample: availability is unknown.

**Interface counters** (`in_octets`, `out_octets`, errors and discards): quantity gained over `elapsed_ms`. Average rate = bytes × 8 / duration. A counter is **absent** rather than wrong in these cases:

- interface that is new, renamed, whose card changed, or for which the device reports a reset;
- counter that decreases, except a 32-bit byte counter whose overflow is certain;
- 32-bit byte counter on an interface fast enough to overflow twice: with a 5 min interval, above about 114 Mbit/s. Recent devices provide 64-bit counters, which are used automatically.

After a failure, the first comparison covers the whole duration of the failure.

## Observed application throughput

Optional test, recorded in the `throughput_metrics` table and sent as a `throughput` event. The probe downloads a designated file, keeping nothing, over a single HTTPS connection (HTTP/1.1).

`mbit_s` = bytes received × 8 / duration in seconds / 1,000,000. The bytes are those of the content, without HTTP, TLS and TCP headers. The duration runs from the reception of the headers to the last byte. TCP slow start is therefore included.

**This is not the maximum capacity of the link.** The result also depends on the server, the distance, the processor of the probe and the traffic of the site at the same time.

| Field | Meaning |
|---|---|
| `bytes`, `duration_ms` | Content received and duration of the transfer |
| `mbit_s` | Absent if the throughput is unknown, never zero. Rounded to three decimals, unless that would give zero |
| `end` | `content` (whole file), `max_bytes` or `max_duration` (limit reached, normal), `interrupted`. Absent if the transfer did not start |
| `cause` | Causes of the HTTPS measurements, or those in the next table |
| `cached` | An intermediate cache says it served the file (`Age`, `X-Cache`, `Cache-Status`, `Cf-Cache-Status`). `false` does not prove the absence of a cache |

| Cause | Meaning |
|---|---|
| `interrupted` | The server stopped before the end. `mbit_s` covers the part received |
| `stopped` | The probe was shutting down |
| `too_short` | Transfer of less than 200 ms: choose a larger file or `max_megabytes` |
| `empty` | No content |
| `timeout` | No headers within 10 s, or no content before `max_duration` |
| `http_<status>` | Any status other than 200 or 206. Redirects are not followed |

**Byte limit**: the probe asks the server for a range (`Range`) of this size and stops reading beyond it. If the server ignores this request, a few MB already on their way may arrive in addition, without being counted.
