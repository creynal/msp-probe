package main

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/retention"
	"github.com/creynal/msp-probe/internal/store"
)

const statusUsage = `Usage: probe status [--json | --first-contact] [--config <file>]

Shows the health of the service, the coverage and the age of the data,
read-only. Exit code 0 if everything is healthy, 4 if a problem is reported.
A probe without a problem that waits for its approval in the API only shows
this, with its customer and site. --json always gives everything.

--first-contact is for the end of an installation: it waits for the first
connection to the private network, at most 90 s, and only says what a person
must approve. Exit code 4 if the probe cannot connect without a correction.
Default configuration: ` + defaultConfigPath + `
`

// maxSilence tolerates two missed heartbeats.
const maxSilence = 3 * collect.HeartbeatEvery

type status struct {
	SchemaVersion int       `json:"schema_version"`
	ProbeUUID     string    `json:"probe_uuid"`
	GeneratedAt   time.Time `json:"generated_at"`
	Healthy       bool      `json:"healthy"`
	Problems      []finding `json:"problems"`
	Running       bool      `json:"running"`

	Service    *health.Service    `json:"service"` // absent if it never ran
	Collectors []health.Collector `json:"collectors"`
	Coverage   []coverage         `json:"coverage"`
	Links      []linkStatus       `json:"links"`
	SNMP       []sampleStatus     `json:"snmp"`
	Throughput []downloadStatus   `json:"throughput"`

	// Identification counts the last contact with each service, by outcome.
	Identification map[string]int `json:"identification,omitempty"`

	Devices         map[inventory.State]int `json:"devices"`
	NewLastDay      int                     `json:"new_devices_24h"`
	LastObservation *time.Time              `json:"last_observation"`
	Sync            syncStatus              `json:"sync"`
	Storage         health.Storage          `json:"storage"`
}

type downloadStatus struct {
	Name string            `json:"name"`
	Last *measure.Download `json:"last_test"` // absent before the first one
}

// coverage never claims that every device of a segment is visible.
type coverage struct {
	Segment string `json:"segment"`
	State   string `json:"state"` // "covered", "partial" or "invisible"
	Recent  int    `json:"recent_devices"`
}

// linkStatus is a result, not a problem of the probe: an unanswered target
// does not degrade the status, a probe that cannot be sent does.
type linkStatus struct {
	Name string          `json:"name"`
	Last *measure.Record `json:"last_window"` // absent before the first one
	// Paused outside the configured hours.
	Paused bool `json:"paused"`
}

type sampleStatus struct {
	Name string          `json:"name"`
	Last *measure.Sample `json:"last_sample"` // absent before the first one
}

type syncStatus struct {
	Enabled bool          `json:"enabled"`
	Last    *time.Time    `json:"last_success"`
	Queue   outbox.Counts `json:"queue"`
	waiting bool          // for a person, see the cause of the collector

	customer, site string // to be approved
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	path := flags.String("config", defaultConfigPath, "")
	asJSON := flags.Bool("json", false, "")
	first := flags.Bool("first-contact", false, "")
	if code, done := parseFlags(flags, args, statusUsage, stdout, stderr); done {
		return code
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	if *first {
		if *asJSON {
			return usageError(stderr, "status: --json and --first-contact are mutually exclusive")
		}
		text, code, err := firstContact(cfg, func() (*status, error) { return readStatus(context.Background(), cfg) })
		if err != nil {
			fmt.Fprintf(stderr, "probe: status unavailable: %v\n", err)
			return exitFailure
		}
		if written := output(stdout, stderr, text); written != exitOK {
			return written
		}
		return code
	}
	s, err := readStatus(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(stderr, "probe: status unavailable: %v\n", err)
		return exitFailure
	}
	text := s.text()
	if *asJSON {
		var b bytes.Buffer
		encoder := json.NewEncoder(&b)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(s); err != nil {
			fmt.Fprintf(stderr, "probe: status unavailable: %v\n", err)
			return exitFailure
		}
		text = b.String()
	}
	if code := output(stdout, stderr, text); code != exitOK || s.Healthy {
		return code
	}
	return exitDegraded
}

const (
	contactTimeout = 90 * time.Second
	// The console of the MSP is next to the API, on another port.
	consolePort = "8443"
)

func consoleURL(cfg config.Config) string { return "https://" + cfg.Sync.Host + ":" + consolePort }

// firstContact waits for the first result of the transmission and tells the
// technician what remains to be done, nothing else.
func firstContact(cfg config.Config, read func() (*status, error)) (text string, code int, err error) {
	const ok = "Installation OK\n"
	if cfg.Mode != config.ModeSync {
		return ok, exitOK, nil
	}
	for end := time.Now().Add(contactTimeout); ; time.Sleep(time.Second) {
		s, err := read()
		if err != nil {
			return "", exitFailure, err
		}
		var c health.Collector
		if i := slices.IndexFunc(s.Collectors, func(c health.Collector) bool { return c.Name == health.Sync }); i >= 0 {
			c = s.Collectors[i]
		}
		known := c.State == health.Pending && c.Cause == "" && c.LastSuccess != nil // before a restart
		if c.State == health.Pending && c.Cause == "" && !known && time.Now().Before(end) {
			continue
		}
		name := nodeName(s.ProbeUUID)
		approve := fmt.Sprintf("lease approve the probe %s in the MSP console : %s\n", name, consoleURL(cfg))
		switch {
		case c.State == health.Healthy || known:
			return ok, exitOK, nil
		case c.State == health.Denied && c.Cause == health.CauseApproval:
			return ok + "\nPlease approve the probe " + name + " in the Tailscale console\nNext, p" + approve, exitOK, nil
		case c.State == health.Pending && c.Cause == health.CauseApproval:
			return ok + "\nP" + approve, exitOK, nil
		case c.State == health.Denied:
			return fmt.Sprintf("Installed, but the probe cannot connect: %s.\nCorrect the cause, for example with a new Tailscale key, then run the installation again.\n", cmp.Or(c.Message, c.Cause)), exitDegraded, nil
		}
		return ok + fmt.Sprintf("\nWarning: %s. The probe tries again by itself. To follow it: sudo probe status\n", cmp.Or(c.Message, c.Cause, "no first contact yet")), exitOK, nil
	}
}

func readStatus(ctx context.Context, cfg config.Config) (*status, error) {
	reader, err := store.OpenReadOnly(ctx, cfg.Storage.StateDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	s := &status{SchemaVersion: 2, ProbeUUID: reader.Probe().UUID.String(), Problems: []finding{}, Links: []linkStatus{}, SNMP: []sampleStatus{}, Throughput: []downloadStatus{}, Devices: map[inventory.State]int{
		inventory.StateRecent: 0, inventory.StateStale: 0, inventory.StateExternal: 0, inventory.StateUndetermined: 0,
	}}
	err = reader.View(ctx, func(tx *sql.Tx) error {
		service, collectors, err := health.Read(ctx, tx)
		if err != nil && !errors.Is(err, health.ErrNeverRan) {
			return err
		}
		s.GeneratedAt = clock().UTC().Truncate(time.Millisecond) // after the snapshot began
		if err == nil {
			s.Service = &service
		}
		s.judgeService()
		s.judgeCollectors(cfg, collectors)

		devices, err := devicesAt(ctx, tx, cfg, s.GeneratedAt)
		if err != nil {
			return err
		}
		s.describe(cfg, devices)
		latest, err := measure.Latest(ctx, tx)
		if err != nil {
			return err
		}
		for _, l := range links(cfg) {
			status := linkStatus{Name: l.Name, Paused: l.Active != nil && !l.Active(s.GeneratedAt)}
			// The name may have been given to another target since.
			if r, ok := latest[l.Name]; ok && r.Target == l.Target && r.Protocol == l.Protocol {
				status.Last = &r
			}
			s.Links = append(s.Links, status)
		}
		samples, err := measure.LatestSamples(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range cfg.SNMP {
			status := sampleStatus{Name: t.Name}
			if v, ok := samples[t.Name]; ok && v.Address == t.Address.String() {
				status.Last = &v
			}
			s.SNMP = append(s.SNMP, status)
		}
		tests, err := measure.LatestDownloads(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range cfg.Throughput {
			status := downloadStatus{Name: t.Name}
			if v, ok := tests[t.Name]; ok && v.URL == t.Target {
				status.Last = &v
			}
			s.Throughput = append(s.Throughput, status)
		}
		if cfg.Identification.Active() {
			if s.Identification, err = inventory.CountAttempts(ctx, tx); err != nil {
				return err
			}
		}
		if s.Sync.Queue, err = outbox.Count(ctx, tx); err != nil {
			return err
		}
		if n := s.Sync.Queue.Rejected; n > 0 {
			s.problem(problemRejected, "", "", "%d events rejected by the API", n)
		}
		if s.Storage, err = retention.Read(ctx, tx, int64(cfg.Storage.MaxMegabytes)*1e6, cfg.Storage.StateDir); err != nil {
			return err
		}
		s.judgeStorage()
		return tx.QueryRowContext(ctx, "SELECT count(*) FROM events WHERE type = ? AND at > ?",
			inventory.EventDeviceNew, s.GeneratedAt.Add(-24*time.Hour).UnixMilli()).Scan(&s.NewLastDay)
	})
	s.Healthy = len(s.Problems) == 0
	return s, err
}

func (s *status) problem(code, subject, cause, format string, args ...any) {
	s.Problems = append(s.Problems, finding{code, subject, cause, fmt.Sprintf(format, args...)})
}

func (s *status) judgeService() {
	if s.Service == nil {
		s.problem(problemNeverRan, "", "", "the service has not recorded anything yet")
		return
	}
	switch silence := s.GeneratedAt.Sub(s.Service.Heartbeat); {
	case s.Service.StoppedAt != nil:
		s.problem(problemStopped, "", "", "service stopped for %s", age(s.GeneratedAt, *s.Service.StoppedAt))
	case silence < 0:
		s.problem(problemClock, "", "", "inconsistent clock: last heartbeat in the future")
	case silence > maxSilence:
		s.problem(problemSilent, "", "", "no heartbeat from the service for %s", age(s.GeneratedAt, s.Service.Heartbeat))
	default:
		s.Running = true
	}
}

// judgeCollectors lists what the configuration expects, so that a removed
// collector disappears and a missing one is visible.
func (s *status) judgeCollectors(cfg config.Config, known map[string]health.Collector) {
	add := func(name string, enabled bool) {
		c, ok := known[name]
		switch {
		case !enabled:
			c = health.Collector{Name: name, State: health.Disabled}
		case !ok || s.Service != nil && c.Since.Before(s.Service.StartedAt): // result of a previous run
			c = health.Collector{Name: name, State: health.Pending, LastSuccess: c.LastSuccess}
		}
		s.Collectors = append(s.Collectors, c)
		if !s.Running && c.State != health.Denied {
			return // the service is the problem; a missing right explains it
		}
		switch c.State {
		case health.Partial, health.Unreachable, health.Denied:
			s.problem(problemCollector, name, c.Cause, "%s: %s (%s)", label(name), stateLabels[c.State], cmp.Or(c.Message, c.Cause))
		case health.Healthy:
			if !strings.HasPrefix(name, health.CapturePrefix) {
				return
			}
			// An unplugged cable raises no error.
			heard := c.Since
			if c.LastSuccess != nil && c.LastSuccess.After(heard) {
				heard = *c.LastSuccess
			}
			if s.GeneratedAt.Sub(heard) > cfg.Inventory.RecentAfter.Duration {
				s.problem(problemCaptureSilent, name, "", "%s: no frame received for %s", label(name), age(s.GeneratedAt, heard))
			}
		}
	}
	for _, name := range cfg.Inventory.Interfaces {
		add(health.CapturePrefix+name, true)
	}
	add(health.KnownDevices, cfg.Verification.KnownEvery.Duration > 0)
	add(health.Discovery, len(cfg.Verification.DiscoverySegments) > 0)
	add(health.ReverseDNS, cfg.ReverseDNS.Server.IsValid())
	add(health.Directory, cfg.Directory.Enabled())
	add(health.DHCPWindows, cfg.DHCPWindows.Enabled())
	add(health.Identification, cfg.Identification.Active())
	for _, t := range cfg.SNMP {
		add(health.SNMPPrefix+t.Name, true)
	}
	for _, l := range cfg.Links {
		add(health.LinkPrefix+l.Name, true)
	}
	for _, t := range cfg.Throughput {
		add(health.ThroughputPrefix+t.Name, true)
	}
	if s.Sync.Enabled = cfg.Mode == config.ModeSync; s.Sync.Enabled {
		add(health.Sync, true)
		c := s.Collectors[len(s.Collectors)-1]
		s.Sync.customer, s.Sync.site = cfg.Sync.Customer, cfg.Sync.Site
		s.Sync.Last, s.Sync.waiting = c.LastSuccess, c.State == health.Pending && c.Cause == health.CauseApproval
	}
}

func (s *status) judgeStorage() {
	switch v := s.Storage; {
	case v.DiskFull:
		s.problem(problemDiskFull, "", "", "disk almost full")
	case v.Level == health.LevelHigh:
		s.problem(problemStorageHigh, "", "", "local storage almost full, old details erased")
	case v.Level == health.LevelCritical:
		s.problem(problemStorageCritical, "", "", "local storage full, collection reduced")
	}
	for _, l := range s.Storage.Losses {
		// An erased local copy or a lost precision is not worth an alert.
		if l.Kind != health.LossLocalMeasure && l.Kind != health.LossPrecision && s.GeneratedAt.Sub(l.Last) < 24*time.Hour {
			s.problem(problemDataLost, l.Kind, "", "out of space, %s: %d in total, last %s ago", lossLabels[l.Kind], l.Count, age(s.GeneratedAt, l.Last))
		}
	}
}

var lossLabels = map[string]string{
	health.LossLinkWindow: "link measurements lost", health.LossSample: "SNMP samples lost", health.LossThroughput: "throughput tests lost", health.LossHealth: "health states not sent",
	health.LossDeviceState: "device states replaced by a full inventory", health.LossLocalMeasure: "local measurements erased before seven days",
	health.LossObservation: "observations refused or reduced", health.LossPrecision: "measurements grouped by hour",
}

func (s *status) describe(cfg config.Config, devices []inventory.Device) {
	recent := make([]int, len(cfg.Inventory.Segments))
	for _, d := range devices {
		s.Devices[d.State]++
		if d.LastSeen != nil && (s.LastObservation == nil || d.LastSeen.After(*s.LastObservation)) {
			s.LastObservation = d.LastSeen
		}
		if d.State != inventory.StateRecent {
			continue
		}
		for i, segment := range cfg.Inventory.Segments {
			for _, a := range d.Addresses {
				if ip, err := netip.ParseAddr(a.IP); err == nil && !a.Reassigned && segment.Contains(ip) {
					recent[i]++
					break
				}
			}
		}
	}
	for i, segment := range cfg.Inventory.Segments {
		c := coverage{Segment: segment.String(), State: "partial", Recent: recent[i]}
		if recent[i] == 0 {
			c.State = "invisible"
		}
		for _, d := range cfg.Verification.DiscoverySegments {
			if recent[i] > 0 && d.Prefix == segment.Prefix {
				c.State = "covered"
			}
		}
		s.Coverage = append(s.Coverage, c)
	}
}

var stateLabels = map[health.State]string{
	health.Healthy: "healthy", health.Partial: "partially available", health.Unreachable: "unreachable",
	health.Denied: "access denied", health.Disabled: "disabled", health.Pending: "pending",
}

var verdictLabels = map[measure.Verdict]string{
	measure.VerdictOK: "good", measure.VerdictPartial: "partial answers", measure.VerdictNoAnswer: "no answer",
	measure.VerdictFailing: "failing", measure.VerdictNotMeasured: "not measured",
}

var coverageLabels = map[string]string{
	"covered":   "covered, capture and discovery",
	"partial":   "partially covered, silent devices invisible",
	"invisible": "invisible, no device seen recently",
}

func label(collector string) string {
	if name, ok := strings.CutPrefix(collector, health.CapturePrefix); ok {
		return "capture " + name
	}
	if name, ok := strings.CutPrefix(collector, health.LinkPrefix); ok {
		return "link " + name
	}
	if name, ok := strings.CutPrefix(collector, health.SNMPPrefix); ok {
		return "SNMP " + name
	}
	if name, ok := strings.CutPrefix(collector, health.ThroughputPrefix); ok {
		return "throughput " + name
	}
	return map[string]string{
		health.KnownDevices: "known device checks", health.Discovery: "discovery", health.ReverseDNS: "reverse DNS",
		health.Directory: "AD directory", health.DHCPWindows: "Windows DHCP leases", health.Identification: "identification", health.Sync: "sync",
	}[collector]
}

func (s *status) text() string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if s.Healthy && s.Sync.waiting {
		line("Waiting for approval in the API: customer %s, site %s", s.Sync.customer, s.Sync.site)
		return b.String()
	}
	if s.Healthy {
		line("Status: healthy")
	} else {
		line("Status: degraded")
		for _, p := range s.Problems {
			line("  - %s", p.Message)
		}
	}
	if v := s.Service; v != nil {
		line("Service: version %s, running for %s, last heartbeat %s ago", v.Version, age(s.GeneratedAt, v.StartedAt), age(s.GeneratedAt, v.Heartbeat))
		line("Frames: %d received, %d rejected, %d lost", v.Frames, v.Rejected, v.Lost)
	}
	line("Collectors:")
	for _, c := range s.Collectors {
		detail := ""
		if c.LastSuccess != nil {
			detail = ", last success " + age(s.GeneratedAt, *c.LastSuccess) + " ago"
		}
		line("  %s: %s%s", label(c.Name), stateLabels[c.State], detail)
	}
	line("Coverage:")
	for _, c := range s.Coverage {
		line("  %s: %s (%d recent)", c.Segment, coverageLabels[c.State], c.Recent)
	}
	if len(s.SNMP) > 0 {
		line("SNMP devices:")
	}
	for _, t := range s.SNMP {
		switch v := t.Last; {
		case v == nil:
			line("  %s: no result yet", t.Name)
		case !v.Answered:
			line("  %s: cannot be read (%s), %s ago", t.Name, v.Cause, age(s.GeneratedAt, v.At))
		default:
			up, faulty := 0, 0
			for _, p := range v.Interfaces {
				if p.Status == "up" {
					up++
				}
				if p.InErrors != nil && *p.InErrors > 0 || p.OutErrors != nil && *p.OutErrors > 0 {
					faulty++
				}
			}
			line("  %s: %d interfaces up, %d with errors, uptime %s, %s ago", t.Name, up, faulty,
				age(v.At, v.At.Add(-time.Duration(v.Uptime)*time.Second)), age(s.GeneratedAt, v.At))
			if p := v.Printer; p != nil {
				line("    printer: %s", cmp.Or(strings.Join(p.Errors, ", "), "no alert"))
			}
			if u := v.UPS; u != nil {
				detail := ""
				if u.Charge != nil {
					detail = fmt.Sprintf(", charge %d%%", *u.Charge)
				}
				if u.Remaining != nil {
					detail += fmt.Sprintf(", runtime %d min", *u.Remaining)
				}
				line("    UPS: source %s, battery %s%s", u.Output, u.Battery, detail)
			}
		}
	}
	if len(s.Links) > 0 {
		line("Links, last measured period:")
	}
	for _, l := range s.Links {
		paused := ""
		if l.Paused {
			paused = ", outside its hours"
		}
		if l.Last == nil {
			line("  %s: no result yet%s", l.Name, paused)
			continue
		}
		detail := ""
		if l.Last.RTT != nil {
			detail = fmt.Sprintf(", median %.1f ms", float64(l.Last.RTT.Median)/float64(time.Millisecond))
		}
		for _, c := range slices.Sorted(maps.Keys(l.Last.Causes)) {
			detail += fmt.Sprintf(", %s × %d", c, l.Last.Causes[c])
		}
		line("  %s (%s, %s): %s, %d answers out of %d%s, %s ago%s", l.Name, l.Last.Path, l.Last.Protocol,
			verdictLabels[l.Last.Verdict], l.Last.Received, l.Last.Sent, detail, age(s.GeneratedAt, l.Last.End), paused)
	}
	if len(s.Throughput) > 0 {
		line("Observed application throughput, last test:")
	}
	for _, t := range s.Throughput {
		v := t.Last
		if v == nil {
			line("  %s: no result yet", t.Name)
			continue
		}
		result := "unknown"
		if v.Rate != nil {
			result = fmt.Sprintf("%.1f Mbit/s", *v.Rate)
		}
		detail := fmt.Sprintf(", %.1f MB in %.1f s", float64(v.Bytes)/1e6, float64(v.DurationMS)/1e3)
		if v.Cause != "" {
			detail += ", " + v.Cause
		}
		if v.Cached {
			detail += ", served from a cache"
		}
		line("  %s (%s): %s%s, %s ago", t.Name, v.Path, result, detail, age(s.GeneratedAt, v.At))
	}
	if len(s.Identification) > 0 {
		var parts []string
		for _, outcome := range slices.Sorted(maps.Keys(s.Identification)) {
			parts = append(parts, fmt.Sprintf("%d %s", s.Identification[outcome], outcome))
		}
		line("Services contacted, last results: %s", strings.Join(parts, ", "))
	}
	line("Devices: %d recent, %d stale, %d known from another source, %d undetermined",
		s.Devices[inventory.StateRecent], s.Devices[inventory.StateStale], s.Devices[inventory.StateExternal], s.Devices[inventory.StateUndetermined])
	line("New in the last 24 h: %d", s.NewLastDay)
	if s.LastObservation == nil {
		line("Last observation: none")
	} else {
		line("Last observation: %s ago", age(s.GeneratedAt, *s.LastObservation))
	}
	line("Storage: %.1f MB of %.0f", float64(s.Storage.UsedBytes)/1e6, float64(s.Storage.LimitBytes)/1e6)
	for _, l := range s.Storage.Losses {
		line("  %s: %d", lossLabels[l.Kind], l.Count)
	}
	switch q := s.Sync.Queue; {
	case !s.Sync.Enabled:
		line("Sync: disabled (local mode)")
	case s.Sync.waiting:
		line("Sync: waiting for approval in the API, %d events pending", q.Pending)
	case s.Sync.Last == nil:
		line("Sync: never succeeded, %d events pending", q.Pending)
	default:
		line("Sync: last success %s ago, %d events pending", age(s.GeneratedAt, *s.Sync.Last), q.Pending)
	}
	return b.String()
}

func age(now, then time.Time) string {
	d := now.Sub(then).Truncate(time.Second)
	switch {
	case d < 0:
		return "an unknown time"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d d", int(d.Hours())/24)
	case d >= time.Hour:
		return fmt.Sprintf("%d h %02d min", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return fmt.Sprintf("%d s", int(d.Seconds()))
}
