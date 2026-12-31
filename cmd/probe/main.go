// Command probe is a standalone network inventory and quality probe.
package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/directory"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/leases"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/retention"
	"github.com/creynal/msp-probe/internal/service"
	"github.com/creynal/msp-probe/internal/snmp"
	"github.com/creynal/msp-probe/internal/store"
	"github.com/creynal/msp-probe/internal/syncer"
	"github.com/creynal/msp-probe/internal/tailnet"
)

// Exit codes are a stable contract used by the RMM; see README.md.
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
	exitConfig  = 3
	// exitDegraded means that the command succeeded and found a problem.
	exitDegraded = 4
)

const defaultConfigPath = "/etc/probe/config.toml"

// version is set at link time with -ldflags "-X main.version=...".
var version = "dev"

// Replaced by tests.
var (
	clock                     = time.Now
	input           io.Reader = os.Stdin
	systemInstaller           = service.System
	interactive               = func() bool {
		info, err := os.Stdin.Stat()
		return err == nil && info.Mode()&fs.ModeCharDevice != 0
	}
)

const usage = `Network inventory and quality probe.

Usage: probe <command> [options]

Commands:
  version       Show the version, revision, OS and architecture
  check-config  Validate a configuration file
  install       Install the systemd service (root)
  run           Observe the network in the foreground until SIGTERM
  status        Show health and coverage
  inventory     Show the local inventory
  diagnostics   Show permissions, counters and limits
  help          Show this help
`

const versionUsage = `Usage: probe version

Shows the version, revision, OS and architecture, without network access.
`

const checkConfigUsage = `Usage: probe check-config --config <file>

Validates the configuration strictly, without network access or changes.
`

const installUsage = `Usage: probe install --config <file> [--api <name>] [--customer <slug>] [--site <slug>]

Sets up the account, the directories, the configuration and the systemd
unit, and copies this program to ` + service.Binary + `. Does nothing if
everything is in place. Does not start or restart the service. Requires root.

With mode = "sync", these settings may be missing from the [sync] section of
the file. They are then taken from the options, or asked for in a terminal,
and written to the installed configuration:

  --api       Full name of the API in the private network (sync.host)
  --customer  Slug of the customer (sync.customer)
  --site      Slug of the site (sync.site)
`

const runUsage = `Usage: probe run [--config <file>]

Observes the configured interfaces until SIGTERM or SIGINT. Sends nothing
without a [verification], [reverse_dns], [directory], [[snmp]], [[links]] or
[[throughput]] section.
Requires Linux and the CAP_NET_RAW capability, without being root.
Default configuration: ` + defaultConfigPath + `
`

const inventoryUsage = `Usage: probe inventory (--json | --table) [--config <file>]

Shows the local inventory, read-only.

  --json   Full document, with provenance and confidence
  --table  Readable summary, one line per device, recent ones first

Default configuration: ` + defaultConfigPath + `
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	command, rest := args[0], args[1:]
	switch {
	case command == "help" || isHelp(command):
		if len(rest) > 0 {
			return usageError(stderr, "unexpected argument: %q", rest[0])
		}
		return output(stdout, stderr, usage)
	case command == "version":
		return runVersion(rest, stdout, stderr)
	case command == "check-config":
		return runCheckConfig(rest, stdout, stderr)
	case command == "install":
		return runInstall(rest, stdout, stderr)
	case command == "diagnostics":
		return runDiagnostics(rest, stdout, stderr)
	case command == "run":
		return runService(rest, stdout, stderr)
	case command == "status":
		return runStatus(rest, stdout, stderr)
	case command == "inventory":
		return runInventory(rest, stdout, stderr)
	case strings.HasPrefix(command, "-"):
		return usageError(stderr, "unknown option: %q", command)
	default:
		return usageError(stderr, "unknown command: %q", command)
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && isHelp(args[0]) {
		return output(stdout, stderr, versionUsage)
	}
	if len(args) > 0 {
		return usageError(stderr, "version: unexpected option or argument: %q", args[0])
	}
	return output(stdout, stderr, fmt.Sprintf("probe %s\nrevision: %s\nos/arch: %s/%s\n",
		version, revision(), runtime.GOOS, runtime.GOARCH))
}

func runCheckConfig(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check-config", flag.ContinueOnError)
	path := flags.String("config", "", "")
	if code, done := parseFlags(flags, args, checkConfigUsage, stdout, stderr); done {
		return code
	}
	if *path == "" {
		return usageError(stderr, "check-config: --config <file> is required")
	}
	if _, err := config.Load(*path); err != nil {
		return configError(stderr, *path, err)
	}
	return output(stdout, stderr, fmt.Sprintf("Valid configuration: %s\n", *path))
}

func runInstall(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	path := flags.String("config", "", "")
	var place config.Place
	flags.StringVar(&place.Host, "api", "", "")
	flags.StringVar(&place.Customer, "customer", "", "")
	flags.StringVar(&place.Site, "site", "", "")
	if code, done := parseFlags(flags, args, installUsage, stdout, stderr); done {
		return code
	}
	if *path == "" {
		return usageError(stderr, "install: --config <file> is required")
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "probe: installation failed: %v\n", err)
		return exitFailure
	}
	document, err := config.ReadFile(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	installer, systemErr := systemInstaller()
	var ask func(string) (string, error)
	if interactive() {
		lines := bufio.NewReader(input)
		ask = func(question string) (string, error) {
			if systemErr != nil {
				return "", systemErr // before the questions, not after
			}
			fmt.Fprint(stderr, question)
			return lines.ReadString('\n')
		}
	}
	document, err = config.Complete(document, place, ask)
	if err != nil && systemErr != nil && errors.Is(err, systemErr) {
		return fail(systemErr)
	} else if err != nil {
		return configError(stderr, *path, err)
	}
	cfg, err := config.Parse(document)
	if err != nil {
		return configError(stderr, *path, err)
	}
	if systemErr != nil {
		return fail(systemErr)
	}
	binary, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	changes, err := installer.Install(binary, document)
	text := ""
	for _, c := range changes {
		text += "Installed: " + c + "\n"
	}
	if err != nil {
		output(stdout, stderr, text)
		return fail(err)
	}
	if text == "" {
		text = "Already installed, nothing changed.\n"
	} else {
		text += "To apply: systemctl restart " + service.UnitName + "\n"
	}
	if cfg.Mode == config.ModeSync {
		text += fmt.Sprintf("Sync: customer %s, site %s, API %s\n", cfg.Sync.Customer, cfg.Sync.Site, cfg.Sync.Host)
	}
	return output(stdout, stderr, text)
}

func runService(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	path := flags.String("config", defaultConfigPath, "")
	if code, done := parseFlags(flags, args, runUsage, stdout, stderr); done {
		return code
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal ends the process at once
	if err := observe(ctx, cfg, slog.New(slog.NewTextHandler(stderr, nil)), capture.Open, nil); err != nil {
		fmt.Fprintf(stderr, "probe: stopped by an error: %v\n", err)
		return exitFailure
	}
	return exitOK
}

// observe runs the collectors until ctx ends, then closes the database.
// Only the transmission uses dial, by default through the private network.
func observe(ctx context.Context, cfg config.Config, log *slog.Logger, open func(string) (capture.Handle, error), dial syncer.Dialer) (err error) {
	s, err := store.Open(ctx, cfg.Storage.StateDir, clock)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	keeper := retention.Keeper{
		Update: s.Update, MaxBytes: int64(cfg.Storage.MaxMegabytes) * 1e6, Now: clock, Log: log,
		Free: func() (int64, error) { return retention.FreeSpace(cfg.Storage.StateDir) },
	}
	listener := collect.Listener{
		Interfaces: cfg.Inventory.Interfaces, RecentAfter: cfg.Inventory.RecentAfter.Duration,
		Open: open, Now: clock, Log: log, Version: version,
		Write: func(ctx context.Context, batch collect.Batch) error {
			return keeper.Save(ctx, func(tx *sql.Tx, storage health.Storage) error { return save(ctx, tx, cfg, batch, storage) })
		},
	}
	known := func(ctx context.Context) (list []inventory.Location, err error) {
		err = s.Update(ctx, func(tx *sql.Tx) error {
			list, err = inventory.Locations(ctx, tx)
			return err
		})
		return list, err
	}
	scope := collect.Scope{
		Interfaces: cfg.Inventory.Interfaces,
		Segments:   prefixes(cfg.Inventory.Segments),
		Exclusions: prefixes(cfg.Inventory.Exclusions),
	}
	if v := cfg.Verification; v.Enabled() {
		verifier := collect.Verifier{
			Scope: scope, KnownEvery: v.KnownEvery.Duration, Discovery: prefixes(v.DiscoverySegments),
			DiscoveryEvery: v.DiscoveryEvery.Duration, PerSecond: v.PerSecond,
			Known: known, Open: capture.OpenSender, Addresses: capture.Addresses, Now: clock, Log: log,
		}
		listener.Tasks = append(listener.Tasks, verifier.Run)
	}
	if r := cfg.ReverseDNS; r.Server.IsValid() {
		resolver := collect.Resolver{
			Scope: scope, Every: r.Every.Duration, Known: known, Now: clock, Log: log,
			Lookup: collect.DNSServer(netip.AddrPortFrom(r.Server.Addr, 53)).Lookup,
		}
		listener.Tasks = append(listener.Tasks, resolver.Run)
	}
	if d := cfg.Directory; d.Enabled() {
		collector := directory.Collector{
			Every: d.Every.Duration, Known: known, Now: clock, Log: log,
			Access: directory.Access{Server: d.Server, Address: netip.AddrPortFrom(d.Address.Addr, 636), CAFile: d.CAFile,
				BaseDN: d.BaseDN, User: d.User, PasswordFile: d.PasswordFile},
			Resolve: directory.DNSServer(netip.AddrPortFrom(d.DNSServer.Addr, 53)).Resolve,
		}
		listener.Tasks = append(listener.Tasks, collector.Run)
	}
	excluded := func(ip netip.Addr) bool {
		return slices.ContainsFunc(cfg.Inventory.Exclusions, func(t config.Target) bool { return t.Contains(ip) })
	}
	if d := cfg.DHCPWindows; d.Enabled() {
		collector := leases.Collector{File: d.File, Scopes: prefixes(d.Scopes), MaxAge: d.MaxAge.Duration,
			Excluded: excluded, Host: hostCards(), Known: known, Now: clock, Log: log}
		listener.Tasks = append(listener.Tasks, collector.Run)
	}
	if len(cfg.SNMP) > 0 {
		collector := snmp.Collector{
			Targets: targets(cfg), Known: known, RecentAfter: cfg.Inventory.RecentAfter.Duration, Now: clock, Log: log,
			Excluded: excluded,
			Host:     hostCards(),
			Local: func(t snmp.Target) bool {
				return slices.ContainsFunc(cfg.Inventory.Segments, func(p config.Prefix) bool { return p.Contains(t.Address.Addr()) })
			},
		}
		listener.Tasks = append(listener.Tasks, collector.Run)
	}
	if len(cfg.Links) > 0 {
		prober := measure.Prober{Allow: func(l measure.Link, ip netip.Addr) bool { return cfg.CheckDestination(l.Path, ip) == nil }}
		runner := measure.Runner{Links: links(cfg), Probe: prober.Probe, Now: clock, Log: log}
		listener.Tasks = append(listener.Tasks, func(ctx context.Context, sink collect.Sink) { runner.Run(ctx, sink) })
	}
	if len(cfg.Throughput) > 0 {
		prober := measure.Prober{Allow: func(l measure.Link, ip netip.Addr) bool { return cfg.CheckDestination(l.Path, ip) == nil }}
		downloader := measure.Downloader{Targets: downloads(cfg), Test: prober.Download, Now: clock, Log: log,
			Last: func(ctx context.Context) (last map[string]measure.Download, err error) {
				err = s.Update(ctx, func(tx *sql.Tx) error {
					last, err = measure.LatestDownloads(ctx, tx)
					return err
				})
				return last, err
			}}
		listener.Tasks = append(listener.Tasks, func(ctx context.Context, sink collect.Sink) { downloader.Run(ctx, sink) })
	}
	if cfg.Mode == config.ModeSync {
		if dial == nil {
			id := s.Probe().UUID.String()
			transport := &tailnet.Transport{StateDir: cfg.Storage.StateDir, Hostname: "probe-" + id[:8], Log: log}
			defer transport.Close()
			dial = transport.Dial
		}
		transmission := syncer.Syncer{Access: syncer.Access(cfg.Sync), Probe: s.Probe().UUID, Dial: dial, Update: s.Update, Now: clock, Log: log}
		listener.Tasks = append(listener.Tasks, func(ctx context.Context, sink collect.Sink) { transmission.Run(ctx, sink) })
	}
	return listener.Run(ctx)
}

// save is the only way to persist results. The queue is not fed in local
// mode, where nobody would ever empty it: a snapshot makes up for it later.
func save(ctx context.Context, tx *sql.Tx, cfg config.Config, batch collect.Batch, storage health.Storage) error {
	at := batch.Health.Service.Heartbeat
	reduced := storage.Level == health.LevelCritical
	if reduced {
		// Nothing that grows, except the state of the probe itself.
		if err := health.AddLoss(ctx, tx, health.LossLinkWindow, int64(len(batch.Links)), at); err != nil {
			return err
		}
		if err := health.AddLoss(ctx, tx, health.LossSample, int64(len(batch.Samples)), at); err != nil {
			return err
		}
		if err := health.AddLoss(ctx, tx, health.LossThroughput, int64(len(batch.Downloads)), at); err != nil {
			return err
		}
		batch.Links, batch.Samples, batch.Downloads = nil, nil, nil
		var err error
		if batch.Observations, err = presences(ctx, tx, batch.Observations, at); err != nil {
			return err
		}
	}
	var touched []uuid.UUID
	for _, o := range batch.Observations {
		r, err := inventory.Apply(ctx, tx, o)
		if err != nil {
			return err
		}
		touched = append(touched, r.Device)
	}
	if err := measure.Save(ctx, tx, batch.Links); err != nil {
		return err
	}
	if err := measure.SaveSamples(ctx, tx, batch.Samples); err != nil {
		return err
	}
	if err := measure.SaveDownloads(ctx, tx, batch.Downloads); err != nil {
		return err
	}
	if err := health.Record(ctx, tx, batch.Health); err != nil {
		return err
	}
	if cfg.Mode == config.ModeLocal {
		return nil
	}
	return outbox.Record(ctx, tx, outbox.Change{Touched: touched, Links: batch.Links, Samples: batch.Samples, Downloads: batch.Downloads, Health: batch.Health, Storage: storage,
		RecentAfter: cfg.Inventory.RecentAfter.Duration, Reduced: reduced})
}

// presences keeps what only confirms a known device, and counts the rest.
func presences(ctx context.Context, tx *sql.Tx, list []inventory.Observation, at time.Time) ([]inventory.Observation, error) {
	var kept []inventory.Observation
	var lost int64
	for _, o := range list {
		known, err := inventory.Known(ctx, tx, o)
		if err != nil {
			return nil, err
		}
		if len(o.Attributes)+len(o.Services) > 0 || !known {
			lost++
		}
		if known {
			o.IPs, o.Attributes, o.Services = nil, nil, nil
			kept = append(kept, o)
		}
	}
	return kept, health.AddLoss(ctx, tx, health.LossObservation, lost, at)
}

// hostCards lists the addresses of this machine, which is not a device to
// discover.
func hostCards() []string {
	var out []string
	cards, _ := net.Interfaces()
	for _, c := range cards {
		if len(c.HardwareAddr) == 6 {
			out = append(out, c.HardwareAddr.String())
		}
	}
	return out
}

func targets(cfg config.Config) []snmp.Target {
	var out []snmp.Target
	for _, s := range cfg.SNMP {
		out = append(out, snmp.Target{
			Name: s.Name, Address: netip.AddrPortFrom(s.Address.Addr, 161), Version: s.Version, User: s.User, AuthProtocol: s.AuthProtocol,
			AuthFile: s.AuthFile, PrivProtocol: s.PrivProtocol, PrivFile: s.PrivFile, CommunityFile: s.CommunityFile, Tables: s.Tables, Every: s.Every.Duration,
		})
	}
	return out
}

func links(cfg config.Config) []measure.Link {
	var out []measure.Link
	for _, l := range cfg.Links {
		if l.Protocol == string(measure.DNS) {
			l.Target = net.JoinHostPort(l.Target, "53")
		}
		out = append(out, measure.Link{
			Name: l.Name, Path: l.Path, Protocol: measure.Protocol(l.Protocol), Target: l.Target, Query: l.Query,
			Interface: l.Interface, Every: l.Every.Duration, Timeout: l.Timeout.Duration,
		})
	}
	return out
}

func downloads(cfg config.Config) []measure.DownloadTarget {
	var out []measure.DownloadTarget
	for _, t := range cfg.Throughput {
		out = append(out, measure.DownloadTarget{Name: t.Name, Path: t.Path, URL: t.Target, Interface: t.Interface,
			Every: t.Every.Duration, MaxBytes: int64(t.MaxMegabytes) * 1e6, MaxDuration: t.MaxDuration.Duration})
	}
	return out
}

func prefixes[T interface{ Masked() netip.Prefix }](list []T) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range list {
		out = append(out, p.Masked())
	}
	return out
}

func runInventory(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("inventory", flag.ContinueOnError)
	path := flags.String("config", defaultConfigPath, "")
	asJSON := flags.Bool("json", false, "")
	asTable := flags.Bool("table", false, "")
	if code, done := parseFlags(flags, args, inventoryUsage, stdout, stderr); done {
		return code
	}
	if *asJSON == *asTable {
		return usageError(stderr, "inventory: choose --json or --table")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	format := inventoryDocument
	if *asTable {
		format = func(ctx context.Context, cfg config.Config) (string, error) {
			s, err := readInventory(ctx, cfg)
			if err != nil {
				return "", err
			}
			return inventoryTable(s), nil
		}
	}
	text, err := format(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(stderr, "probe: inventory unavailable: %v\n", err)
		return exitFailure
	}
	return output(stdout, stderr, text)
}

type inventorySnapshot struct {
	SchemaVersion int                `json:"schema_version"`
	RulesVersion  int                `json:"rules_version"`
	ProbeUUID     string             `json:"probe_uuid"`
	GeneratedAt   time.Time          `json:"generated_at"` // reference of the device states
	Devices       []inventory.Device `json:"devices"`
}

func inventoryDocument(ctx context.Context, cfg config.Config) (string, error) {
	snapshot, err := readInventory(ctx, cfg)
	if err != nil {
		return "", err
	}
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(snapshot)
	return text.String(), err
}

func readInventory(ctx context.Context, cfg config.Config) (*inventorySnapshot, error) {
	reader, err := store.OpenReadOnly(ctx, cfg.Storage.StateDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	s := &inventorySnapshot{SchemaVersion: 1, RulesVersion: inventory.RulesVersion, ProbeUUID: reader.Probe().UUID.String()}
	if err := reader.View(ctx, func(tx *sql.Tx) (err error) {
		// Read inside the snapshot: a sighting cannot be later than the clock.
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM probe_state").Scan(new(int)); err != nil {
			return err
		}
		s.GeneratedAt = clock().UTC().Truncate(time.Millisecond)
		s.Devices, err = devicesAt(ctx, tx, cfg, s.GeneratedAt)
		return err
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func devicesAt(ctx context.Context, tx *sql.Tx, cfg config.Config, now time.Time) ([]inventory.Device, error) {
	listened, err := health.ReadListened(ctx, tx)
	if err != nil {
		return nil, err
	}
	return inventory.Read(ctx, tx, inventory.Freshness{Now: now, RecentAfter: cfg.Inventory.RecentAfter.Duration, Listened: listened})
}

// parseFlags reports whether the command is already finished, and its code.
func parseFlags(flags *flag.FlagSet, args []string, usage string, stdout, stderr io.Writer) (code int, done bool) {
	flags.SetOutput(io.Discard)
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return output(stdout, stderr, usage), true
	} else if err != nil {
		return usageError(stderr, "%s: %v", flags.Name(), err), true
	}
	if flags.NArg() > 0 {
		return usageError(stderr, "%s: unexpected argument: %q", flags.Name(), flags.Arg(0)), true
	}
	return exitOK, false
}

func configError(stderr io.Writer, path string, err error) int {
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stderr, "probe: configuration not found: %s\nGive its location with --config <file>.\n", path)
		return exitConfig
	}
	fmt.Fprintf(stderr, "probe: invalid configuration: %s\n%v\n", path, err)
	return exitConfig
}

// revision returns the VCS revision embedded by the Go toolchain, if any.
func revision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	rev, suffix := "", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			rev = s.Value
		case s.Key == "vcs.modified" && s.Value == "true":
			suffix = "-dirty"
		}
	}
	if rev == "" {
		return "unknown"
	}
	return rev + suffix
}

func isHelp(arg string) bool {
	return arg == "-h" || arg == "--help"
}

func output(stdout, stderr io.Writer, text string) int {
	if _, err := io.WriteString(stdout, text); err != nil {
		fmt.Fprintf(stderr, "probe: cannot write the output: %v\n", err)
		return exitFailure
	}
	return exitOK
}

func usageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "probe: "+format+"\nSee \"probe help\".\n", args...)
	return exitUsage
}
