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

const statusUsage = `Usage : probe status [--json] [--config <fichier>]

Affiche la santé du service, la couverture et l'ancienneté des données, en
lecture seule. Code 0 si tout est sain, 4 si un problème est signalé.
Configuration par défaut : ` + defaultConfigPath + `
`

// maxSilence tolerates two missed heartbeats.
const maxSilence = 3 * collect.HeartbeatEvery

type status struct {
	SchemaVersion int       `json:"schema_version"`
	ProbeUUID     string    `json:"probe_uuid"`
	GeneratedAt   time.Time `json:"generated_at"`
	Healthy       bool      `json:"healthy"`
	Problems      []string  `json:"problems"`
	Running       bool      `json:"running"`

	Service    *health.Service    `json:"service"` // absent if it never ran
	Collectors []health.Collector `json:"collectors"`
	Coverage   []coverage         `json:"coverage"`
	Links      []linkStatus       `json:"links"`
	SNMP       []sampleStatus     `json:"snmp"`
	Throughput []downloadStatus   `json:"throughput"`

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
}

type sampleStatus struct {
	Name string          `json:"name"`
	Last *measure.Sample `json:"last_sample"` // absent before the first one
}

type syncStatus struct {
	Enabled bool          `json:"enabled"`
	Last    *time.Time    `json:"last_success"`
	Queue   outbox.Counts `json:"queue"`
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	path := flags.String("config", defaultConfigPath, "")
	asJSON := flags.Bool("json", false, "")
	if code, done := parseFlags(flags, args, statusUsage, stdout, stderr); done {
		return code
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	s, err := readStatus(context.Background(), cfg)
	if err != nil {
		fmt.Fprintf(stderr, "probe : état indisponible : %v\n", err)
		return exitFailure
	}
	text := s.text()
	if *asJSON {
		var b bytes.Buffer
		encoder := json.NewEncoder(&b)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(s); err != nil {
			fmt.Fprintf(stderr, "probe : état indisponible : %v\n", err)
			return exitFailure
		}
		text = b.String()
	}
	if code := output(stdout, stderr, text); code != exitOK || s.Healthy {
		return code
	}
	return exitDegraded
}

func readStatus(ctx context.Context, cfg config.Config) (*status, error) {
	reader, err := store.OpenReadOnly(ctx, cfg.Storage.StateDir)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	s := &status{SchemaVersion: 1, ProbeUUID: reader.Probe().UUID.String(), Problems: []string{}, Links: []linkStatus{}, SNMP: []sampleStatus{}, Throughput: []downloadStatus{}, Devices: map[inventory.State]int{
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
			status := linkStatus{Name: l.Name}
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
		if s.Sync.Queue, err = outbox.Count(ctx, tx); err != nil {
			return err
		}
		if n := s.Sync.Queue.Rejected; n > 0 {
			s.problem("%d événements refusés par l'API", n)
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

func (s *status) problem(format string, args ...any) {
	s.Problems = append(s.Problems, fmt.Sprintf(format, args...))
}

func (s *status) judgeService() {
	if s.Service == nil {
		s.problem("le service n'a encore rien enregistré")
		return
	}
	switch silence := s.GeneratedAt.Sub(s.Service.Heartbeat); {
	case s.Service.StoppedAt != nil:
		s.problem("service arrêté depuis %s", age(s.GeneratedAt, *s.Service.StoppedAt))
	case silence < 0:
		s.problem("horloge incohérente : dernier signe de vie dans le futur")
	case silence > maxSilence:
		s.problem("service sans signe de vie depuis %s", age(s.GeneratedAt, s.Service.Heartbeat))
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
			s.problem("%s : %s (%s)", label(name), stateLabels[c.State], cause(c))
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
				s.problem("%s : aucune trame reçue depuis %s", label(name), age(s.GeneratedAt, heard))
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
		s.Sync.Last = s.Collectors[len(s.Collectors)-1].LastSuccess
	}
}

func (s *status) judgeStorage() {
	switch v := s.Storage; {
	case v.DiskFull:
		s.problem("espace disque presque épuisé")
	case v.Level == health.LevelHigh:
		s.problem("stockage local presque plein, détails anciens effacés")
	case v.Level == health.LevelCritical:
		s.problem("stockage local plein, collecte réduite")
	}
	for _, l := range s.Storage.Losses {
		// An erased local copy or a lost precision is not worth an alert.
		if l.Kind != health.LossLocalMeasure && l.Kind != health.LossPrecision && s.GeneratedAt.Sub(l.Last) < 24*time.Hour {
			s.problem("manque de place, %s : %d au total, la dernière fois il y a %s", lossLabels[l.Kind], l.Count, age(s.GeneratedAt, l.Last))
		}
	}
}

var lossLabels = map[string]string{
	health.LossLinkWindow: "mesures de liens perdues", health.LossSample: "relevés SNMP perdus", health.LossThroughput: "tests de débit perdus", health.LossHealth: "états de santé non transmis",
	health.LossDeviceState: "états d'appareils remplacés par un inventaire complet", health.LossLocalMeasure: "mesures locales effacées avant sept jours",
	health.LossObservation: "observations refusées ou réduites", health.LossPrecision: "mesures regroupées par heure",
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
	health.Healthy: "sain", health.Partial: "partiellement disponible", health.Unreachable: "inaccessible",
	health.Denied: "accès refusé", health.Disabled: "désactivé", health.Pending: "en attente",
}

// cause translates the codes stored by the measurements.
func cause(c health.Collector) string {
	if strings.HasPrefix(c.Name, health.LinkPrefix) || strings.HasPrefix(c.Name, health.ThroughputPrefix) {
		if text := map[string]string{
			measure.CausePermission: "droit CAP_NET_RAW manquant", measure.CauseInterface: "interface absente ou coupée",
			measure.CauseNoRoute: "aucune route", measure.CauseForbidden: "destination interdite", measure.CauseLocal: "erreur locale",
		}[c.Cause]; text != "" {
			return text
		}
	}
	return c.Cause
}

var verdictLabels = map[measure.Verdict]string{
	measure.VerdictOK: "bon", measure.VerdictPartial: "réponses partielles", measure.VerdictNoAnswer: "aucune réponse",
	measure.VerdictFailing: "en échec", measure.VerdictNotMeasured: "non mesuré",
}

var coverageLabels = map[string]string{
	"covered":   "couvert, écoute et découverte",
	"partial":   "partiellement couvert, appareils muets invisibles",
	"invisible": "invisible, aucun appareil vu récemment",
}

func label(collector string) string {
	if name, ok := strings.CutPrefix(collector, health.CapturePrefix); ok {
		return "écoute " + name
	}
	if name, ok := strings.CutPrefix(collector, health.LinkPrefix); ok {
		return "mesure " + name
	}
	if name, ok := strings.CutPrefix(collector, health.SNMPPrefix); ok {
		return "SNMP " + name
	}
	if name, ok := strings.CutPrefix(collector, health.ThroughputPrefix); ok {
		return "débit " + name
	}
	return map[string]string{
		health.KnownDevices: "vérification des appareils connus", health.Discovery: "découverte", health.ReverseDNS: "DNS inverse",
		health.Directory: "annuaire AD", health.DHCPWindows: "baux DHCP Windows", health.Sync: "transmission",
	}[collector]
}

func (s *status) text() string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if s.Healthy {
		line("État : sain")
	} else {
		line("État : dégradé")
		for _, p := range s.Problems {
			line("  - %s", p)
		}
	}
	if v := s.Service; v != nil {
		line("Service : version %s, démarré depuis %s, dernier signe de vie il y a %s", v.Version, age(s.GeneratedAt, v.StartedAt), age(s.GeneratedAt, v.Heartbeat))
		line("Trames : %d reçues, %d refusées, %d pertes", v.Frames, v.Rejected, v.Lost)
	}
	line("Collecteurs :")
	for _, c := range s.Collectors {
		detail := ""
		if c.LastSuccess != nil {
			detail = ", dernier succès il y a " + age(s.GeneratedAt, *c.LastSuccess)
		}
		line("  %s : %s%s", label(c.Name), stateLabels[c.State], detail)
	}
	line("Couverture :")
	for _, c := range s.Coverage {
		line("  %s : %s (%d récents)", c.Segment, coverageLabels[c.State], c.Recent)
	}
	if len(s.SNMP) > 0 {
		line("Équipements SNMP :")
	}
	for _, t := range s.SNMP {
		switch v := t.Last; {
		case v == nil:
			line("  %s : pas encore de résultat", t.Name)
		case !v.Answered:
			line("  %s : aucune lecture possible (%s), il y a %s", t.Name, v.Cause, age(s.GeneratedAt, v.At))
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
			line("  %s : %d interfaces actives, %d avec erreurs, en marche depuis %s, il y a %s", t.Name, up, faulty,
				age(v.At, v.At.Add(-time.Duration(v.Uptime)*time.Second)), age(s.GeneratedAt, v.At))
			if p := v.Printer; p != nil {
				line("    imprimante : %s", cmp.Or(strings.Join(p.Errors, ", "), "aucune alerte"))
			}
			if u := v.UPS; u != nil {
				detail := ""
				if u.Charge != nil {
					detail = fmt.Sprintf(", charge %d %%", *u.Charge)
				}
				if u.Remaining != nil {
					detail += fmt.Sprintf(", autonomie %d min", *u.Remaining)
				}
				line("    onduleur : source %s, batterie %s%s", u.Output, u.Battery, detail)
			}
		}
	}
	if len(s.Links) > 0 {
		line("Liens, dernière période mesurée :")
	}
	for _, l := range s.Links {
		if l.Last == nil {
			line("  %s : pas encore de résultat", l.Name)
			continue
		}
		detail := ""
		if l.Last.RTT != nil {
			detail = fmt.Sprintf(", médiane %.1f ms", float64(l.Last.RTT.Median)/float64(time.Millisecond))
		}
		for _, c := range slices.Sorted(maps.Keys(l.Last.Causes)) {
			detail += fmt.Sprintf(", %s × %d", c, l.Last.Causes[c])
		}
		line("  %s (%s, %s) : %s, %d réponses sur %d%s, il y a %s", l.Name, l.Last.Path, l.Last.Protocol,
			verdictLabels[l.Last.Verdict], l.Last.Received, l.Last.Sent, detail, age(s.GeneratedAt, l.Last.End))
	}
	if len(s.Throughput) > 0 {
		line("Débit applicatif observé, dernier test :")
	}
	for _, t := range s.Throughput {
		v := t.Last
		if v == nil {
			line("  %s : pas encore de résultat", t.Name)
			continue
		}
		result := "inconnu"
		if v.Rate != nil {
			result = fmt.Sprintf("%.1f Mbit/s", *v.Rate)
		}
		detail := fmt.Sprintf(", %.1f Mo en %.1f s", float64(v.Bytes)/1e6, float64(v.DurationMS)/1e3)
		if v.Cause != "" {
			detail += ", " + v.Cause
		}
		if v.Cached {
			detail += ", servi par un cache"
		}
		line("  %s (%s) : %s%s, il y a %s", t.Name, v.Path, result, detail, age(s.GeneratedAt, v.At))
	}
	line("Appareils : %d récents, %d anciens, %d connus par une autre source, %d indéterminés",
		s.Devices[inventory.StateRecent], s.Devices[inventory.StateStale], s.Devices[inventory.StateExternal], s.Devices[inventory.StateUndetermined])
	line("Nouveaux sur 24 h : %d", s.NewLastDay)
	if s.LastObservation == nil {
		line("Dernière observation : aucune")
	} else {
		line("Dernière observation : il y a %s", age(s.GeneratedAt, *s.LastObservation))
	}
	line("Stockage : %.1f Mo sur %.0f", float64(s.Storage.UsedBytes)/1e6, float64(s.Storage.LimitBytes)/1e6)
	for _, l := range s.Storage.Losses {
		line("  %s : %d", lossLabels[l.Kind], l.Count)
	}
	switch q := s.Sync.Queue; {
	case !s.Sync.Enabled:
		line("Synchronisation : désactivée (mode local)")
	case s.Sync.Last == nil:
		line("Synchronisation : aucun envoi réussi, %d événements en attente", q.Pending)
	default:
		line("Synchronisation : dernier envoi réussi il y a %s, %d événements en attente", age(s.GeneratedAt, *s.Sync.Last), q.Pending)
	}
	return b.String()
}

func age(now, then time.Time) string {
	d := now.Sub(then).Truncate(time.Second)
	switch {
	case d < 0:
		return "une date future"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d j", int(d.Hours())/24)
	case d >= time.Hour:
		return fmt.Sprintf("%d h %02d min", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return fmt.Sprintf("%d s", int(d.Seconds()))
}
