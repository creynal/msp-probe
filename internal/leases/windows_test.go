package leases

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	exported = time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC)
	site     = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
)

const header = "IPAddress,ClientId,HostName,AddressState,LeaseExpiryTime,ExportedAt\n"

// row describes an active lease of the export of reference.
func row(ip, mac, name string) string {
	return strings.Join([]string{ip, mac, name, "Active", "2026-01-09T08:00:00Z", "2026-01-02T08:00:00Z"}, ",") + "\n"
}

func TestParse(t *testing.T) {
	data, err := os.ReadFile("../../testdata/dhcp-windows/leases.csv")
	if err != nil {
		t.Fatal(err)
	}
	want := []lease{
		{netip.MustParseAddr("192.168.1.10"), "00:11:22:00:00:10", "pc-lease.example.lan"},
		{netip.MustParseAddr("192.168.1.20"), "00:11:22:00:00:20", "printer, lobby"},
		{netip.MustParseAddr("192.168.1.40"), "02:11:22:00:00:40", "mobile-known"},
		{netip.MustParseAddr("192.168.1.41"), "02:11:22:00:00:41", "mobile-unknown"},
		{netip.MustParseAddr("192.168.1.60"), "00:11:22:00:00:60", ""},
		{netip.MustParseAddr("192.168.1.250"), "00:11:22:00:00:fa", "excluded"},
	}
	// Windows adds a byte order mark and its own line ends.
	for _, text := range []string{string(data), "\ufeff" + strings.ReplaceAll(string(data), "\n", "\r\n")} {
		e, err := parse([]byte(text), exported, site)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(e.leases, want) || !e.at.Equal(exported) || e.expired != 1 || e.outside != 1 || e.noMAC != 1 || e.problem() != nil {
			t.Errorf("export = %+v, %v", e, e.problem())
		}
	}
}

// A lease ends at its expiry, not after.
func TestExpiry(t *testing.T) {
	expiry := time.Date(2026, 1, 9, 8, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		now  time.Time
		kept int
	}{{expiry.Add(-time.Second), 1}, {expiry, 0}, {expiry.Add(time.Second), 0}} {
		e, err := parse([]byte(header+row("192.168.1.10", "00-11-22-00-00-10", "a")), tt.now, site)
		if err != nil || len(e.leases) != tt.kept || e.expired != 1-tt.kept {
			t.Errorf("%v: %+v, %v", tt.now, e, err)
		}
	}
}

func TestParseRefusesTheFile(t *testing.T) {
	good := row("192.168.1.10", "00-11-22-00-00-10", "hunter2")
	for name, tt := range map[string]struct{ text, want string }{
		"empty":           {"", "columns"},
		"header only":     {header, "no readable lease"},
		"type line":       {"#TYPE System.Object\n" + header + good, "columns"},
		"semicolons":      {strings.ReplaceAll(header+good, ",", ";"), "columns"},
		"missing column":  {strings.Replace(header, "HostName,", "", 1) + good, "columns"},
		"other order":     {strings.Replace(header, "IPAddress,ClientId", "ClientId,IPAddress", 1) + good, "columns"},
		"utf-16":          {"\xff\xfeI\x00P\x00", "UTF-16"},
		"utf-16 be":       {"\xfe\xff\x00I\x00P", "UTF-16"},
		"two exports":     {header + good + strings.Replace(good, "2026-01-02T08:00:00Z", "2026-01-02T09:00:00Z", 1), "several export dates"},
		"future":          {header + strings.Replace(good, "2026-01-02T08:00:00Z", "2026-01-02T08:05:01Z", 1), "future"},
		"unreadable date": {header + strings.Replace(good, "2026-01-02T08:00:00Z", "02/01/2026 08:00:00", 1), "no readable lease"},
	} {
		if e, err := parse([]byte(tt.text), exported, site); err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %+v, %v", name, e, err)
		}
	}
	if _, err := parse([]byte(header+strings.Replace(good, "2026-01-02T08:00:00Z", "2026-01-02T08:05:00Z", 1)), exported, site); err != nil {
		t.Errorf("small clock difference: %v", err)
	}
}

func TestParseRefusesALine(t *testing.T) {
	good := row("192.168.1.10", "00-11-22-00-00-10", "a")
	for name, bad := range map[string]string{
		"address":        row("192.168.1", "00-11-22-00-00-11", "b"),
		"ipv6":           row("fd00::1", "00-11-22-00-00-11", "b"),
		"no client":      row("192.168.1.11", "", "b"),
		"unknown state":  strings.Replace(row("192.168.1.11", "00-11-22-00-00-11", "b"), "Active", "Leased", 1),
		"local expiry":   strings.Replace(row("192.168.1.11", "00-11-22-00-00-11", "b"), "2026-01-09T08:00:00Z", "09/01/2026 08:00:00", 1),
		"zoned expiry":   strings.Replace(row("192.168.1.11", "00-11-22-00-00-11", "b"), "2026-01-09T08:00:00Z", "2026-01-09T08:00:00+01:00", 1),
		"missing field":  "192.168.1.11,00-11-22-00-00-11,b\n",
		"cut date":       strings.TrimSuffix(row("192.168.1.11", "00-11-22-00-00-11", "b"), "0Z\n") + "\n",
		"stray quote":    `192.168.1.11,00-11-22-00-00-11,b"c,Active,,2026-01-02T08:00:00Z` + "\n",
		"unquoted comma": row("192.168.1.11", "00-11-22-00-00-11", "b,c"),
	} {
		e, err := parse([]byte(header+good+bad+row("192.168.1.12", "00-11-22-00-00-12", "c")), exported, site)
		if err != nil || len(e.leases) != 2 || e.invalid != 1 || e.first != 3 || e.problem() == nil || !strings.Contains(e.problem().Error(), "line 3") {
			t.Errorf("%s: %+v, %v", name, e, err)
		}
	}
	// A transfer cut inside a quoted name.
	e, err := parse([]byte(header+good+`192.168.1.11,00-11-22-00-00-11,"b`), exported, site)
	if err != nil || len(e.leases) != 1 || e.problem() == nil {
		t.Errorf("cut file: %+v, %v", e, err)
	}
}

func TestClientsWithoutMAC(t *testing.T) {
	for _, id := range []string{"00-11-22-00-00", "01-00-11-22-00-00-10", "00-00-00-00-00-00", "01-00-5e-00-00-01", "workstation", "00:11:22:00:00:10"} {
		e, err := parse([]byte(header+row("192.168.1.10", id, "a")), exported, site)
		if err != nil || len(e.leases) != 0 || e.noMAC != 1 || e.problem() != nil {
			t.Errorf("%s: %+v, %v", id, e, err)
		}
	}
}

func TestLimitAndScopes(t *testing.T) {
	var b strings.Builder
	b.WriteString(header)
	wide := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
	line := func(i int) string {
		hex := strconv.FormatInt(int64(0x10000+i), 16)[1:]
		return row("10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256), "00-11-22-00-"+hex[:2]+"-"+hex[2:], "a")
	}
	for i := range maxLeases {
		b.WriteString(line(i))
	}
	if e, err := parse([]byte(b.String()), exported, wide); err != nil || len(e.leases) != maxLeases || e.problem() != nil {
		t.Errorf("full: %v, %v", err, e.problem())
	}
	b.WriteString(line(maxLeases))
	if e, err := parse([]byte(b.String()), exported, wide); err != nil || len(e.leases) != maxLeases || e.problem() == nil {
		t.Errorf("over: %v", err)
	}
	if e, err := parse([]byte(b.String()), exported, site); err != nil || len(e.leases) != 0 || e.problem() == nil || !strings.Contains(e.problem().Error(), "scopes") {
		t.Errorf("wrong scopes: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	data, err := os.ReadFile("../../testdata/dhcp-windows/leases.csv")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(data))
	f.Add(header + row("192.168.1.10", "00-11-22-00-00-10", "\"a\nb\""))
	f.Fuzz(func(t *testing.T, text string) {
		e, err := parse([]byte(text), exported, site)
		if err != nil {
			return
		}
		r := run{Collector: &Collector{Excluded: func(netip.Addr) bool { return false }}}
		list, _ := r.describe(e, nil)
		for _, o := range list {
			if err := o.Validate(); err != nil {
				t.Errorf("%+v: %v", o, err)
			}
		}
	})
}

// TestExportScript runs the delivered script in a real PowerShell, with a
// simulated DhcpServer module, under settings that change dates.
func TestExportScript(t *testing.T) {
	program := os.Getenv("PROBE_LAB_PWSH")
	if program == "" {
		t.Skip("PROBE_LAB_PWSH is not set")
	}
	script, err := filepath.Abs("../../deploy/export-dhcp-windows.ps1")
	if err != nil {
		t.Fatal(err)
	}
	// As with the real module, the preferences of the caller are not seen.
	const module = `
$expiry = [datetime]::SpecifyKind([datetime]::new(2099, 7, 1, 12, 0, 0), 'Local')
function Get-DhcpServerv4Scope { [CmdletBinding()] param($ComputerName)
  foreach ($s in $env:SCOPES -split ' ') { [pscustomobject]@{ ScopeId = [ipaddress]$s } } }
function Get-DhcpServerv4Lease { [CmdletBinding()] param($ComputerName, $ScopeId)
  if ($env:FAILS -eq "$ScopeId") { Write-Error 'refused'; return }
  if ("$ScopeId" -eq '192.168.1.0') {
    [pscustomobject]@{ IPAddress = [ipaddress]'192.168.1.10'; ClientId = '00-11-22-00-00-10'; HostName = "caf$([char]0xe9), ""1"""; AddressState = 'Active'; LeaseExpiryTime = $expiry }
    [pscustomobject]@{ IPAddress = [ipaddress]'192.168.1.20'; ClientId = '00-11-22-00-00-20'; HostName = $null; AddressState = 'ActiveReservation'; LeaseExpiryTime = $null }
  }
  if ("$ScopeId" -eq '192.168.2.0') { [pscustomobject]@{ IPAddress = [ipaddress]'192.168.2.10'; ClientId = '00-11-22-00-00-30'; HostName = 'b'; AddressState = 'Active'; LeaseExpiryTime = $expiry } }
}
`
	all := []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	for name, tt := range map[string]struct {
		culture, zone, scopes, fails string
		args                         []string
		want                         int // zero: failure, the previous file stays
	}{
		"paris":       {"fr_FR", "Europe/Paris", "192.168.1.0 192.168.2.0 192.168.3.0", "", nil, 3},
		"new york":    {"en_US", "America/New_York", "192.168.1.0", "", nil, 2},
		"other clock": {"ar_SA", "UTC", "192.168.1.0", "", nil, 2},
		"one scope":   {"fi_FI", "UTC", "192.168.1.0 192.168.2.0", "", []string{"-ScopeId", "192.168.2.0"}, 1},
		"two scopes":  {"fr_FR", "UTC", "192.168.1.0 192.168.2.0 192.168.4.0", "192.168.4.0", []string{"-ScopeId", "192.168.1.0,192.168.2.0"}, 3},
		"wrong scope": {"fr_FR", "UTC", "192.168.1.0", "", []string{"-ScopeId", "10.0.0.0"}, 0},
		"no lease":    {"fr_FR", "UTC", "192.168.3.0", "", nil, 0},
		"half read":   {"fr_FR", "UTC", "192.168.1.0 192.168.2.0", "192.168.2.0", nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "leases.csv")
			modules := filepath.Join(dir, "modules")
			if err := os.MkdirAll(filepath.Join(modules, "DhcpServer"), 0o700); err != nil {
				t.Fatal(err)
			}
			for file, text := range map[string]string{path: "previous", filepath.Join(modules, "DhcpServer", "DhcpServer.psm1"): module} {
				if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), program, append([]string{"-NoProfile", "-NonInteractive", "-File", script, "-Path", path}, tt.args...)...)
			cmd.Env = append(os.Environ(), "HOME="+dir, "POWERSHELL_TELEMETRY_OPTOUT=1", "PSModulePath="+modules, "LC_ALL="+tt.culture+".UTF-8", "TZ="+tt.zone,
				"SCOPES="+tt.scopes, "FAILS="+tt.fails)
			output, runErr := cmd.CombinedOutput()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path + ".tmp"); err == nil {
				t.Error("temporary file left")
			}
			if tt.want == 0 {
				if runErr == nil || string(data) != "previous" {
					t.Errorf("%v: %s\n%s", runErr, data, output)
				}
				return
			}
			e, err := parse(data, time.Now(), all)
			if runErr != nil || err != nil || len(e.leases) != tt.want || e.problem() != nil {
				t.Fatalf("%v, %v: %+v\n%s\n%s", runErr, err, e, data, output)
			}
			if age := time.Since(e.at); age < 0 || age > time.Minute {
				t.Errorf("exported %v ago", age)
			}
			if tt.want != 1 && e.leases[0].name != "café, \"1\"" {
				t.Errorf("name = %q", e.leases[0].name)
			}
			zone, err := time.LoadLocation(tt.zone)
			if err != nil {
				t.Fatal(err)
			}
			if expiry := time.Date(2099, 7, 1, 12, 0, 0, 0, zone).UTC().Format(timeFormat); !strings.Contains(string(data), expiry) {
				t.Errorf("expiry %s not found in\n%s", expiry, data)
			}
		})
	}
}
