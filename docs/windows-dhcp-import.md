# Importing Windows DHCP leases

Optional. The probe reads a local file and never connects to the DHCP server: no account, no network request. Supported product: the DHCP role of Windows Server 2012 or later, IPv4 only.

## Setup

1. On the DHCP server, schedule [export-dhcp-windows.ps1](../deploy/export-dhcp-windows.ps1) every hour, with an account in the "DHCP Users" group (read-only):

```powershell
powershell.exe -NoProfile -File export-dhcp-windows.ps1 -Path C:\ProgramData\probe\dhcp-windows.csv -ScopeId 192.168.1.0,192.168.20.0
```

2. Transfer the file to the probe through the RMM, then put it in place in a single step, as root:

```sh
install -o root -g probe -m 0640 dhcp-windows.csv /etc/probe/.dhcp-windows.new
mv /etc/probe/.dhcp-windows.new /etc/probe/dhcp-windows.csv
```

3. Add the `[dhcp_windows]` section, see [examples/dhcp-windows.toml](../examples/dhcp-windows.toml). No restart is needed afterwards for a new export.

Without `-ScopeId`, all scopes are exported. On a multi-site server, setting it avoids putting the data of other sites on the probe. If the export fails, the old file stays in place and is eventually reported as too old.

The file contains names and MAC addresses. Restrict its permissions on the server and during the transfer.

## Format

UTF-8 CSV, with or without a BOM, comma-separated. The first line must be exactly:

```csv
IPAddress,ClientId,HostName,AddressState,LeaseExpiryTime,ExportedAt
192.168.1.10,00-11-22-00-00-10,pc-reception.example.lan,Active,2026-01-09T08:00:00Z,2026-01-02T08:00:00Z
192.168.1.20,00-11-22-00-00-20,printer,ActiveReservation,,2026-01-02T08:00:00Z
```

| Column | Rule |
|---|---|
| `IPAddress` | IPv4 address |
| `ClientId` | MAC address, six bytes separated by `-`. Any other identifier is counted, then ignored |
| `HostName` | Optional |
| `AddressState` | Value of [`DhcpServerv4Lease`](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/dhcpserverpsprov/dhcpserverv4lease). `Active` and `ActiveReservation` are imported, the other known values ignored |
| `LeaseExpiryTime` | UTC date. Empty: no expiry |
| `ExportedAt` | UTC date of the start of the export, identical on all lines |

A direct `Get-DhcpServerv4Lease | Export-Csv` is rejected: its dates depend on the language and time zone of the server, and nothing in it says when it was made.

Limits: 8 MiB and 5,000 leases. An invalid line is rejected and reported without blocking the others. A different header, several export dates or a date in the future cause the whole file to be rejected.

## What the probe keeps

- **`dhcp_lease`** (medium confidence) and **`name`** (low, because the device is more reliable when it announces itself), with the `dhcp_windows` source and the date of the export.
- **No presence**: a device known only through its lease has the `external` state. The lease is neither a used address nor a new device, and merges nothing.
- **Expired lease**: ignored, even if the file has not been renewed since. The last imported value stays visible with its date.
- **Conflict**: the most reliable value wins, then the most recent. The others stay in `conflicts`. An assignment heard on the LAN after the export therefore prevails over it.
- **Private MAC**: kept only if the probe has seen it on a single segment.
- **AD directory**: a name from the lease is not used to link a device to its AD account.
- **Absence**: a lease that disappeared from the file erases nothing. A device that nothing mentions any more is forgotten after 30 days, or 14 days with only a private MAC, according to the retention rules.
- **Writes**: an unchanged lease is rewritten only once every 6 h.
- **API**: the name and the card are sent, not `dhcp_lease`.

The file is read again every 5 min. `probe status` reports a file that is missing, unreadable, too old (`max_age`) or incomplete. The log gives numbers, never a name or an address.

## Limits

- A single file, therefore a single server. Two servers in failover have the same leases: exporting one is enough. Scopes split between two independent servers are not supported.
- A client identified by a DUID, common on Linux, is not imported.
- Inactive reservations and IPv6 leases are not read.
