package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/leases"
	"github.com/creynal/msp-probe/internal/secret"
	"github.com/creynal/msp-probe/internal/tailnet"
)

const diagnosticsUsage = `Usage: probe diagnostics [--json] [--config <file>]

Shows the collectors, interfaces, permissions, counters and visibility
limits, read-only, without secrets or device names. Run it as root or as the
account of the service. Exit code 4 if a problem is reported.
Default configuration: ` + defaultConfigPath + `
`

type diagnostics struct {
	SchemaVersion int             `json:"schema_version"`
	GeneratedAt   time.Time       `json:"generated_at"`
	Version       string          `json:"version"`
	Revision      string          `json:"revision"`
	Platform      string          `json:"platform"`
	Mode          string          `json:"mode"`
	Problems      []finding       `json:"problems"` // those of the status included
	Interfaces    []interfaceInfo `json:"interfaces"`
	Files         []fileInfo      `json:"files"`
	DatabaseBytes int64           `json:"database_bytes"` // auxiliary files included
	Limits        []finding       `json:"limits"`
	Status        *status         `json:"status"` // absent if the database cannot be read
}

type interfaceInfo struct {
	Name     string   `json:"name"`
	State    string   `json:"state"`    // "up", "down", "missing" or "unsupported"
	Segments []string `json:"segments"` // declared ones in which it has an address
}

// fileInfo never tells what a file contains.
type fileInfo struct {
	Role  string `json:"role"` // key of the configuration, "state_dir" or "enrollment_key"
	Path  string `json:"path"`
	State string `json:"state"` // "ok", "missing", "unreadable", "exposed" or "invalid"
}

func runDiagnostics(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("diagnostics", flag.ContinueOnError)
	path := flags.String("config", defaultConfigPath, "")
	asJSON := flags.Bool("json", false, "")
	if code, done := parseFlags(flags, args, diagnosticsUsage, stdout, stderr); done {
		return code
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	d := diagnose(context.Background(), cfg)
	text := d.text()
	if *asJSON {
		var b bytes.Buffer
		encoder := json.NewEncoder(&b)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(d); err != nil {
			fmt.Fprintf(stderr, "probe: diagnostics unavailable: %v\n", err)
			return exitFailure
		}
		text = b.String()
	}
	if code := output(stdout, stderr, text); code != exitOK || len(d.Problems) == 0 {
		return code
	}
	return exitDegraded
}

func diagnose(ctx context.Context, cfg config.Config) diagnostics {
	d := diagnostics{SchemaVersion: 2, GeneratedAt: clock().UTC().Truncate(time.Millisecond), Version: version, Revision: revision(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH, Mode: cfg.Mode, Problems: []finding{}, Files: []fileInfo{}}
	s, err := readStatus(ctx, cfg)
	if err != nil {
		d.problem(problemDatabase, "", "", "cannot read the database: %v", err)
	} else {
		d.Status = s
		d.Problems = append(d.Problems, s.Problems...)
	}
	for _, name := range cfg.Inventory.Interfaces {
		d.inspect(name, cfg)
	}
	d.files(cfg)
	d.Limits = limits(cfg)
	return d
}

func (d *diagnostics) problem(code, subject, cause, format string, args ...any) {
	d.Problems = append(d.Problems, finding{code, subject, cause, fmt.Sprintf(format, args...)})
}

func (d *diagnostics) inspect(name string, cfg config.Config) {
	info := interfaceInfo{Name: name, State: "up", Segments: []string{}}
	iface, err := net.InterfaceByName(name)
	switch {
	case err != nil:
		info.State = "missing"
	case len(iface.HardwareAddr) != 6 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0:
		info.State = "unsupported"
	case iface.Flags&net.FlagUp == 0:
		info.State = "down"
	}
	if err == nil {
		addresses, _ := iface.Addrs() // none on error
		for _, s := range cfg.Inventory.Segments {
			if slices.ContainsFunc(addresses, func(a net.Addr) bool {
				p, err := netip.ParsePrefix(a.String())
				return err == nil && s.Contains(p.Addr())
			}) {
				info.Segments = append(info.Segments, s.String())
			}
		}
	}
	if info.State != "up" {
		d.problem(problemInterface, name, info.State, "interface %s: %s", name, interfaceLabels[info.State])
	}
	d.Interfaces = append(d.Interfaces, info)
}

func (d *diagnostics) files(cfg config.Config) {
	add := func(role, path, state string) {
		d.Files = append(d.Files, fileInfo{role, path, state})
		if state != "ok" {
			d.problem(problemFile, role, state, "%s: %s", fileLabel(role), fileStates[state])
		}
	}
	state := "ok"
	if info, err := os.Stat(cfg.Storage.StateDir); err != nil {
		state = fileState(err)
	} else if !info.IsDir() {
		state = "invalid"
	} else if info.Mode().Perm()&0o077 != 0 {
		state = "exposed"
	}
	add("state_dir", cfg.Storage.StateDir, state)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, err := os.Stat(filepath.Join(cfg.Storage.StateDir, "probe.db"+suffix)); err == nil {
			d.DatabaseBytes += info.Size()
		}
	}
	type file struct {
		role, path string
		secret     bool
	}
	files := []file{
		{"sync.client_cert", cfg.Sync.ClientCert, false}, {"sync.client_key", cfg.Sync.ClientKey, true},
		{"sync.token_file", cfg.Sync.TokenFile, true}, {"sync.ca_file", cfg.Sync.CAFile, false},
		{"directory.password_file", cfg.Directory.PasswordFile, true}, {"directory.ca_file", cfg.Directory.CAFile, false},
	}
	for _, s := range cfg.SNMP {
		files = append(files, file{health.SNMPPrefix + s.Name + ".auth_password_file", s.AuthFile, true}, file{health.SNMPPrefix + s.Name + ".priv_password_file", s.PrivFile, true},
			file{health.SNMPPrefix + s.Name + ".community_file", s.CommunityFile, true})
	}
	for _, f := range files {
		if f.path == "" {
			continue
		}
		_, err := secret.ReadFile(f.path, f.secret)
		add(f.role, f.path, fileState(err))
	}
	if path := cfg.DHCPWindows.File; path != "" {
		add("dhcp_windows.file", path, fileState(leases.Check(path)))
	}
	if cfg.Mode != config.ModeSync {
		return
	}
	// Its presence is normal before the enrolment, and only then.
	key := filepath.Join(cfg.Storage.StateDir, tailnet.KeyFile)
	if _, err := secret.ReadFile(key, true); !errors.Is(err, fs.ErrNotExist) {
		add("enrollment_key", key, fileState(err))
	}
}

func fileState(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.Is(err, fs.ErrPermission):
		return "unreadable"
	case errors.Is(err, secret.ErrExposed), errors.Is(err, leases.ErrExposed):
		return "exposed"
	}
	return "invalid"
}

var fileStates = map[string]string{
	"ok": "ok", "missing": "missing", "unreadable": "not readable by this account",
	"exposed": "accessible to other accounts", "invalid": "wrong type or size",
}

func fileLabel(role string) string {
	if name, ok := strings.CutPrefix(role, health.SNMPPrefix); ok {
		dot := strings.LastIndex(name, ".")
		return map[string]string{
			".auth_password_file": "SNMP authentication ", ".priv_password_file": "SNMP encryption ", ".community_file": "SNMP community ",
		}[name[dot:]] + name[:dot]
	}
	return map[string]string{
		"state_dir": "state directory", "sync.client_cert": "probe certificate", "sync.client_key": "probe key", "sync.token_file": "probe token",
		"sync.ca_file": "API CA certificate", "directory.password_file": "directory password", "directory.ca_file": "directory CA certificate",
		"dhcp_windows.file": "Windows DHCP leases", "enrollment_key": "pending enrollment key",
	}[role]
}

var interfaceLabels = map[string]string{"up": "up", "down": "down", "missing": "not found", "unsupported": "not Ethernet"}

// limits follow from the configuration: what no reading can reveal.
func limits(cfg config.Config) []finding {
	var list []finding
	add := func(code, subject, message string) {
		list = append(list, finding{Code: code, Subject: subject, Message: message})
	}
	add(limitVLAN, "", "Only the VLANs of the captured interfaces are visible. A route to another network does not make it visible.")
	add(limitPassive, "", "A DHCP renewal between two other machines and an isolated Wi-Fi client may remain invisible.")
	if len(cfg.Verification.DiscoverySegments) == 0 {
		add(limitNoDiscovery, "", "Capture only, without discovery: a silent device with a static address remains invisible.")
	}
	for _, s := range cfg.Inventory.Segments {
		covered := slices.ContainsFunc(cfg.Verification.DiscoverySegments, func(p config.Prefix) bool { return p.Prefix == s.Prefix })
		if len(cfg.Verification.DiscoverySegments) > 0 && !covered {
			add(limitUnchecked, s.String(), s.String()+": not fully checked, silent devices may be missing.")
		}
	}
	if cfg.Verification.Enabled() {
		add(limitARP, "", "Checks use ARP, hence IPv4 only.")
	}
	if !cfg.ReverseDNS.Server.IsValid() {
		add(limitNoDNS, "", "Reverse DNS not configured: only the names announced by the devices are known.")
	}
	if cfg.Directory.Enabled() {
		add(limitDirectory, "", "The AD directory proves no presence. A computer is linked to a seen device only if its announced name and the domain DNS agree.")
	}
	if cfg.DHCPWindows.Enabled() {
		add(limitLeases, "", "A Windows DHCP lease proves no presence. A client without a MAC address, or with a private MAC never seen on the LAN, is ignored.")
	}
	if i := cfg.Identification; i.Active() {
		message := "Identification contacts services (" + strings.Join(i.Protocols(), ", ") + ") of the devices: an EDR may report it. A firewall on a device hides them."
		if !i.Always() {
			message += " Only " + i.Calendar.String() + " (" + cfg.Timezone + ")."
		}
		add(limitIdentification, "", message)
	}
	for _, s := range cfg.SNMP {
		if s.Version == config.SNMPVersion2c {
			add(limitClearText, s.Name, "SNMPv2c ("+s.Name+"): the community travels in clear text on the network.")
		}
	}
	for _, l := range cfg.Links {
		if !l.Always() {
			add(limitHours, health.LinkPrefix+l.Name, fmt.Sprintf("Link %s: measured only %s (%s). A failure outside these hours is not seen.", l.Name, l.Calendar, cfg.Timezone))
		}
	}
	for _, t := range cfg.Throughput {
		if !t.Always() {
			add(limitHours, health.ThroughputPrefix+t.Name, fmt.Sprintf("Throughput %s: tested only %s (%s).", t.Name, t.Calendar, cfg.Timezone))
		}
		add(limitThroughput, t.Name, fmt.Sprintf("Throughput (%s): up to %d MB received per day. It describes a download, not the capacity of the link.", t.Name, t.DailyMegabytes()))
	}
	return list
}

func (d *diagnostics) text() string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("Version: %s (%s), %s, %s mode", d.Version, d.Revision, d.Platform, d.Mode)
	if len(d.Problems) == 0 {
		line("Problems: none")
	} else {
		line("Problems:")
		for _, p := range d.Problems {
			line("  - %s", p.Message)
		}
	}
	line("Interfaces:")
	for _, i := range d.Interfaces {
		detail := "no address in a declared segment"
		if len(i.Segments) > 0 {
			detail = "address in " + strings.Join(i.Segments, ", ")
		}
		line("  %s: %s, %s", i.Name, interfaceLabels[i.State], detail)
	}
	if s := d.Status; s != nil {
		line("Collectors:")
		for _, c := range s.Collectors {
			detail := ""
			if text := cmp.Or(c.Message, c.Cause); text != "" {
				detail = " (" + text + ")"
			}
			line("  %s: %s%s", label(c.Name), stateLabels[c.State], detail)
		}
		if v := s.Service; v != nil {
			line("Frames: %d received, %d rejected, %d lost", v.Frames, v.Rejected, v.Lost)
		}
		line("Sending queue: %d pending, %d rejected", s.Sync.Queue.Pending, s.Sync.Queue.Rejected)
	}
	line("Files:")
	for _, f := range d.Files {
		line("  %s, %s: %s", fileLabel(f.Role), f.Path, fileStates[f.State])
	}
	line("Database: %.1f MB", float64(d.DatabaseBytes)/1e6)
	line("Visibility limits:")
	for _, l := range d.Limits {
		line("  - %s", l.Message)
	}
	return b.String()
}
