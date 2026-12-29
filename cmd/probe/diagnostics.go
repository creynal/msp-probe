package main

import (
	"bytes"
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
	"github.com/creynal/msp-probe/internal/leases"
	"github.com/creynal/msp-probe/internal/secret"
	"github.com/creynal/msp-probe/internal/tailnet"
)

const diagnosticsUsage = `Usage : probe diagnostics [--json] [--config <fichier>]

Affiche les collecteurs, les interfaces, les droits, les compteurs et les
limites de visibilité, en lecture seule, sans secret ni nom d'appareil. À
lancer en root ou sous le compte du service. Code 4 si un problème est signalé.
Configuration par défaut : ` + defaultConfigPath + `
`

type diagnostics struct {
	SchemaVersion int             `json:"schema_version"`
	GeneratedAt   time.Time       `json:"generated_at"`
	Version       string          `json:"version"`
	Revision      string          `json:"revision"`
	Platform      string          `json:"platform"`
	Mode          string          `json:"mode"`
	Problems      []string        `json:"problems"` // those of the status included
	Interfaces    []interfaceInfo `json:"interfaces"`
	Files         []fileInfo      `json:"files"`
	DatabaseBytes int64           `json:"database_bytes"` // auxiliary files included
	Limits        []string        `json:"limits"`
	Status        *status         `json:"status"` // absent if the database cannot be read
}

type interfaceInfo struct {
	Name     string   `json:"name"`
	State    string   `json:"state"`    // "up", "down", "missing" or "unsupported"
	Segments []string `json:"segments"` // declared ones in which it has an address
}

// fileInfo never tells what a file contains.
type fileInfo struct {
	Role  string `json:"role"`
	Path  string `json:"path"`
	State string `json:"state"` // "ok", "missing" or a defect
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
			fmt.Fprintf(stderr, "probe : diagnostic indisponible : %v\n", err)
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
	d := diagnostics{SchemaVersion: 1, GeneratedAt: clock().UTC().Truncate(time.Millisecond), Version: version, Revision: revision(),
		Platform: runtime.GOOS + "/" + runtime.GOARCH, Mode: cfg.Mode, Problems: []string{}, Files: []fileInfo{}}
	s, err := readStatus(ctx, cfg)
	if err != nil {
		d.problem("base illisible : %v", err)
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

func (d *diagnostics) problem(format string, args ...any) {
	d.Problems = append(d.Problems, fmt.Sprintf(format, args...))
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
		d.problem("interface %s : %s", name, interfaceLabels[info.State])
	}
	d.Interfaces = append(d.Interfaces, info)
}

func (d *diagnostics) files(cfg config.Config) {
	add := func(role, path, state string) {
		d.Files = append(d.Files, fileInfo{role, path, state})
		if state != "ok" {
			d.problem("%s : %s", role, fileLabel(state))
		}
	}
	state := "ok"
	if info, err := os.Stat(cfg.Storage.StateDir); err != nil {
		state = fileState(err)
	} else if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		state = "accessible à d'autres comptes"
	}
	add("répertoire d'état", cfg.Storage.StateDir, state)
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
		{"certificat de la sonde", cfg.Sync.ClientCert, false}, {"clé de la sonde", cfg.Sync.ClientKey, true},
		{"jeton de la sonde", cfg.Sync.TokenFile, true}, {"autorité de l'API", cfg.Sync.CAFile, false},
		{"mot de passe de l'annuaire", cfg.Directory.PasswordFile, true}, {"autorité de l'annuaire", cfg.Directory.CAFile, false},
	}
	for _, s := range cfg.SNMP {
		files = append(files, file{"authentification SNMP " + s.Name, s.AuthFile, true}, file{"chiffrement SNMP " + s.Name, s.PrivFile, true},
			file{"communauté SNMP " + s.Name, s.CommunityFile, true})
	}
	for _, f := range files {
		if f.path == "" {
			continue
		}
		_, err := secret.ReadFile(f.path, f.secret)
		add(f.role, f.path, fileState(err))
	}
	if path := cfg.DHCPWindows.File; path != "" {
		add("baux DHCP Windows", path, fileState(leases.Check(path)))
	}
	if cfg.Mode != config.ModeSync {
		return
	}
	// Its presence is normal before the enrolment, and only then.
	key := filepath.Join(cfg.Storage.StateDir, tailnet.KeyFile)
	if _, err := secret.ReadFile(key, true); !errors.Is(err, fs.ErrNotExist) {
		add("clé d'enrôlement en attente", key, fileState(err))
	}
}

func fileState(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.Is(err, fs.ErrPermission):
		return "illisible pour ce compte"
	}
	return "type, taille ou droits incorrects"
}

func fileLabel(state string) string {
	if state == "missing" {
		return "absent"
	}
	return state
}

var interfaceLabels = map[string]string{"up": "active", "down": "coupée", "missing": "introuvable", "unsupported": "non Ethernet"}

// limits follow from the configuration: what no reading can reveal.
func limits(cfg config.Config) []string {
	list := []string{
		"Seuls les VLAN des interfaces écoutées sont visibles. Une route vers un autre réseau ne le rend pas visible.",
		"Un renouvellement DHCP entre deux autres machines et un client Wi-Fi isolé peuvent rester invisibles.",
	}
	if len(cfg.Verification.DiscoverySegments) == 0 {
		list = append(list, "Écoute seule, sans découverte : un appareil muet à adresse fixe reste invisible.")
	}
	for _, s := range cfg.Inventory.Segments {
		covered := slices.ContainsFunc(cfg.Verification.DiscoverySegments, func(p config.Prefix) bool { return p.Prefix == s.Prefix })
		if len(cfg.Verification.DiscoverySegments) > 0 && !covered {
			list = append(list, s.String()+" : pas entièrement vérifié, les appareils muets peuvent manquer.")
		}
	}
	if cfg.Verification.Enabled() {
		list = append(list, "Les vérifications utilisent ARP, donc IPv4 seulement.")
	}
	if !cfg.ReverseDNS.Server.IsValid() {
		list = append(list, "DNS inverse non configuré : seuls les noms annoncés par les appareils sont connus.")
	}
	if cfg.Directory.Enabled() {
		list = append(list, "L'annuaire AD ne prouve aucune présence. Un ordinateur n'est relié à un appareil vu que si son nom annoncé et le DNS du domaine concordent.")
	}
	if cfg.DHCPWindows.Enabled() {
		list = append(list, "Un bail DHCP Windows ne prouve aucune présence. Un client sans adresse MAC, ou à MAC privée jamais vue sur le LAN, est ignoré.")
	}
	for _, s := range cfg.SNMP {
		if s.Version == config.SNMPVersion2c {
			list = append(list, "SNMPv2c ("+s.Name+") : la communauté circule en clair sur le réseau.")
		}
	}
	for _, t := range cfg.Throughput {
		list = append(list, fmt.Sprintf("Débit (%s) : jusqu'à %d Mo reçus par jour. Il décrit un téléchargement, pas la capacité du lien.", t.Name, t.DailyMegabytes()))
	}
	return list
}

func (d *diagnostics) text() string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("Version : %s (%s), %s, mode %s", d.Version, d.Revision, d.Platform, d.Mode)
	if len(d.Problems) == 0 {
		line("Problèmes : aucun")
	} else {
		line("Problèmes :")
		for _, p := range d.Problems {
			line("  - %s", p)
		}
	}
	line("Interfaces :")
	for _, i := range d.Interfaces {
		detail := "aucune adresse dans un segment déclaré"
		if len(i.Segments) > 0 {
			detail = "adresse dans " + strings.Join(i.Segments, ", ")
		}
		line("  %s : %s, %s", i.Name, interfaceLabels[i.State], detail)
	}
	if s := d.Status; s != nil {
		line("Collecteurs :")
		for _, c := range s.Collectors {
			detail := ""
			if c.Cause != "" {
				detail = " (" + cause(c) + ")"
			}
			line("  %s : %s%s", label(c.Name), stateLabels[c.State], detail)
		}
		if v := s.Service; v != nil {
			line("Trames : %d reçues, %d refusées, %d pertes", v.Frames, v.Rejected, v.Lost)
		}
		line("File d'envoi : %d en attente, %d refusés", s.Sync.Queue.Pending, s.Sync.Queue.Rejected)
	}
	line("Fichiers :")
	for _, f := range d.Files {
		line("  %s, %s : %s", f.Role, f.Path, fileLabel(f.State))
	}
	line("Base : %.1f Mo", float64(d.DatabaseBytes)/1e6)
	line("Limites de visibilité :")
	for _, l := range d.Limits {
		line("  - %s", l)
	}
	return b.String()
}
