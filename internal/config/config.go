// Package config loads and strictly validates the probe configuration.
// It never touches the network.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/pelletier/go-toml/v2"
)

const (
	// ModeLocal keeps every result on the probe: no enrolment, no transmission.
	ModeLocal = "local"
	// ModeSync also sends them to the private API.
	ModeSync = "sync"
)

const (
	maxFileSize = 1 << 20

	defaultStateDir    = "/var/lib/probe"
	defaultMegabytes   = 500
	minMegabytes       = 50
	maxMegabytes       = 5000
	defaultRecentAfter = 15 * time.Minute
	minRecentAfter     = time.Minute
	maxRecentAfter     = 7 * 24 * time.Hour // local history target

	minIPv4Bits = 16
	minIPv6Bits = 48

	defaultPerSecond      = 5
	maxPerSecond          = 20
	minKnownEvery         = time.Minute
	maxKnownEvery         = 24 * time.Hour
	defaultDiscoveryEvery = 24 * time.Hour
	minDiscoveryEvery     = time.Hour
	maxDiscoveryEvery     = 7 * 24 * time.Hour
	minDiscoveryBits      = 22 // 1024 addresses

	defaultReverseEvery = 24 * time.Hour
	minReverseEvery     = time.Hour
	maxReverseEvery     = 7 * 24 * time.Hour

	defaultDirectoryEvery = 6 * time.Hour
	minDirectoryEvery     = time.Hour
	maxDirectoryEvery     = 7 * 24 * time.Hour
)

// Config is the validated content of the configuration file.
type Config struct {
	Mode         string       `toml:"mode"`
	Storage      Storage      `toml:"storage"`
	Inventory    Inventory    `toml:"inventory"`
	Verification Verification `toml:"verification"`
	ReverseDNS   ReverseDNS   `toml:"reverse_dns"`
	Directory    Directory    `toml:"directory"`
	DHCPWindows  DHCPWindows  `toml:"dhcp_windows"`
	SNMP         []SNMP       `toml:"snmp"`
	Links        []Link       `toml:"links"`
	Throughput   []Throughput `toml:"throughput"`
	Sync         Sync         `toml:"sync"`
}

// Sync designates the private API and the files that hold the secrets.
type Sync struct {
	Host       string `toml:"host"`        // the port and the path are fixed
	ClientCert string `toml:"client_cert"` // with client_key, or else token_file
	ClientKey  string `toml:"client_key"`
	TokenFile  string `toml:"token_file"`
	CAFile     string `toml:"ca_file"` // absent: authorities of the system
}

// Verification sends ARP requests. It is off by default: each part needs
// its own key.
type Verification struct {
	KnownEvery        Duration `toml:"known_every"`        // zero: known devices are not checked
	DiscoverySegments []Prefix `toml:"discovery_segments"` // empty: no discovery
	DiscoveryEvery    Duration `toml:"discovery_every"`
	PerSecond         int      `toml:"max_per_second"`
}

// Enabled reports whether the probe may send ARP requests.
func (v Verification) Enabled() bool {
	return v.KnownEvery.Duration != 0 || len(v.DiscoverySegments) > 0
}

// ReverseDNS asks one server for the names of the observed addresses.
type ReverseDNS struct {
	Server Address  `toml:"server"` // absent: off
	Every  Duration `toml:"every"`
}

// Directory reads the computers of an Active Directory domain. It is off
// without a section.
type Directory struct {
	Server       string   `toml:"server"`  // name verified in the certificate
	Address      Address  `toml:"address"` // the only destination, always on port 636
	CAFile       string   `toml:"ca_file"` // absent: authorities of the system
	BaseDN       string   `toml:"base_dn"`
	User         string   `toml:"bind_user"`
	PasswordFile string   `toml:"password_file"`
	DNSServer    Address  `toml:"dns_server"` // absent: the same address
	Every        Duration `toml:"every"`
}

// Enabled reports whether the section is present.
func (d Directory) Enabled() bool { return d != Directory{Every: Duration{defaultDirectoryEvery}} }

// Address is a single IP address.
type Address struct{ netip.Addr }

// UnmarshalText implements encoding.TextUnmarshaler.
func (a *Address) UnmarshalText(text []byte) error {
	v, err := netip.ParseAddr(string(text))
	if err != nil || v.Zone() != "" {
		return fmt.Errorf("adresse invalide %q, exemple attendu : \"192.168.1.1\"", text)
	}
	a.Addr = v
	return nil
}

// Storage locates local data.
type Storage struct {
	StateDir     string `toml:"state_dir"`
	MaxMegabytes int    `toml:"max_megabytes"` // auxiliary files included
}

// Inventory bounds what the probe may observe.
type Inventory struct {
	Interfaces  []string `toml:"interfaces"`
	Segments    []Prefix `toml:"segments"`
	Exclusions  []Target `toml:"exclusions"`
	RecentAfter Duration `toml:"recent_after"`
}

// Duration is written as a Go duration string such as "15m".
type Duration struct{ time.Duration }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	if err != nil {
		return fmt.Errorf("durée invalide %q, exemple attendu : \"15m\"", text)
	}
	d.Duration = v
	return nil
}

// Prefix is a network in CIDR notation, without host bits.
type Prefix struct{ netip.Prefix }

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *Prefix) UnmarshalText(text []byte) error {
	v, err := netip.ParsePrefix(string(text))
	if err != nil {
		return fmt.Errorf("réseau invalide %q, exemple attendu : \"192.168.1.0/24\"", text)
	}
	if v != v.Masked() {
		return fmt.Errorf("réseau invalide %q, vouliez-vous écrire %q ?", text, v.Masked())
	}
	p.Prefix = v
	return nil
}

// Target is a single address or a network in CIDR notation.
type Target struct{ netip.Prefix }

// UnmarshalText implements encoding.TextUnmarshaler.
func (t *Target) UnmarshalText(text []byte) error {
	if addr, err := netip.ParseAddr(string(text)); err == nil && addr.Zone() == "" {
		t.Prefix = netip.PrefixFrom(addr, addr.BitLen())
		return nil
	}
	var p Prefix
	if err := p.UnmarshalText(text); err != nil {
		return err
	}
	t.Prefix = p.Prefix
	return nil
}

// Load reads and validates a configuration file.
func Load(path string) (Config, error) {
	// Checked before opening: opening a FIFO would block.
	info, err := os.Stat(path)
	if err != nil {
		return Config{}, err
	}
	if !info.Mode().IsRegular() {
		return Config{}, errors.New("n'est pas un fichier ordinaire")
	}
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return Config{}, err
	}
	if len(data) > maxFileSize {
		return Config{}, fmt.Errorf("fichier trop volumineux, maximum %d octets", maxFileSize)
	}
	return Parse(data)
}

// Parse decodes and validates a TOML document. Unknown keys are errors.
func Parse(data []byte) (Config, error) {
	cfg := Config{
		Storage:   Storage{StateDir: defaultStateDir, MaxMegabytes: defaultMegabytes},
		Inventory: Inventory{RecentAfter: Duration{defaultRecentAfter}},
		Verification: Verification{
			DiscoveryEvery: Duration{defaultDiscoveryEvery}, PerSecond: defaultPerSecond,
		},
		ReverseDNS:  ReverseDNS{Every: Duration{defaultReverseEvery}},
		Directory:   Directory{Every: Duration{defaultDirectoryEvery}},
		DHCPWindows: DHCPWindows{MaxAge: Duration{defaultLeaseAge}},
	}
	if err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&cfg); err != nil {
		return Config{}, describe(err)
	}
	cfg.prepareLinks()
	cfg.prepareSNMP()
	cfg.prepareThroughput()
	if d := &cfg.Directory; d.Enabled() && !d.DNSServer.IsValid() {
		d.DNSServer = d.Address
	}
	if d := &cfg.DHCPWindows; d.Enabled() && d.Scopes == nil {
		for _, s := range cfg.Inventory.Segments {
			if s.Addr().Is4() {
				d.Scopes = append(d.Scopes, s)
			}
		}
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// describe adds positions without quoting the document, which could expose
// a secret pasted into the file by mistake.
func describe(err error) error {
	var strict *toml.StrictMissingError
	if errors.As(err, &strict) {
		var errs []error
		for i := range strict.Errors {
			line, _ := strict.Errors[i].Position()
			errs = append(errs, fmt.Errorf("ligne %d : clé inconnue %q", line, strings.Join(strict.Errors[i].Key(), ".")))
		}
		return errors.Join(errs...)
	}
	var decode *toml.DecodeError
	if errors.As(err, &decode) {
		line, _ := decode.Position()
		return fmt.Errorf("ligne %d : %w", line, err)
	}
	return err
}

func (c Config) validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	switch c.Mode {
	case ModeLocal:
		if c.Sync != (Sync{}) {
			fail("sync : section sans effet en mode %q, à retirer", ModeLocal)
		}
	case ModeSync:
		errs = append(errs, c.Sync.validate()...)
	case "":
		fail("mode : valeur obligatoire, %q ou %q attendu", ModeLocal, ModeSync)
	default:
		fail("mode : valeur %q non prise en charge, %q ou %q attendu", c.Mode, ModeLocal, ModeSync)
	}

	if n := c.Storage.MaxMegabytes; n < minMegabytes || n > maxMegabytes {
		errs = append(errs, fmt.Errorf("storage.max_megabytes : %d hors limites, de %d à %d attendu", n, minMegabytes, maxMegabytes))
	}
	if dir := c.Storage.StateDir; !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		fail("storage.state_dir : chemin absolu et normalisé attendu, reçu %q", dir)
	}

	inv := c.Inventory
	if len(inv.Interfaces) == 0 {
		fail("inventory.interfaces : au moins une interface est obligatoire")
	}
	seen := make(map[string]bool)
	for _, name := range inv.Interfaces {
		if err := checkInterface(name); err != nil {
			fail("inventory.interfaces : %w", err)
		} else if seen[name] {
			fail("inventory.interfaces : %q en double", name)
		}
		seen[name] = true
	}

	if len(inv.Segments) == 0 {
		fail("inventory.segments : au moins un réseau est obligatoire")
	}
	for i, segment := range inv.Segments {
		if err := checkSegment(segment.Prefix); err != nil {
			fail("inventory.segments : %w", err)
		}
		for _, other := range inv.Segments[:i] {
			if segment.Overlaps(other.Prefix) {
				fail("inventory.segments : %s et %s se chevauchent", other, segment)
			}
		}
	}
	for _, exclusion := range inv.Exclusions {
		if !contained(exclusion.Prefix, inv.Segments) {
			fail("inventory.exclusions : %s n'appartient à aucun segment déclaré", exclusion)
		}
	}

	if d := inv.RecentAfter.Duration; d < minRecentAfter || d > maxRecentAfter {
		fail("inventory.recent_after : %s hors limites, entre %s et %s attendu", d, minRecentAfter, maxRecentAfter)
	}

	v := c.Verification
	if d := v.KnownEvery.Duration; d != 0 && (d < minKnownEvery || d > maxKnownEvery) {
		fail("verification.known_every : %s hors limites, entre %s et %s attendu", d, minKnownEvery, maxKnownEvery)
	}
	for i, p := range v.DiscoverySegments {
		switch {
		case !p.Addr().Is4():
			fail("verification.discovery_segments : %s n'est pas un réseau IPv4", p)
		case !contained(p.Prefix, inv.Segments):
			fail("verification.discovery_segments : %s n'appartient à aucun segment déclaré", p)
		case p.Bits() < minDiscoveryBits:
			fail("verification.discovery_segments : %s trop étendu, /%d au minimum", p, minDiscoveryBits)
		}
		for _, other := range v.DiscoverySegments[:i] {
			if p.Overlaps(other.Prefix) {
				fail("verification.discovery_segments : %s et %s se chevauchent", other, p)
			}
		}
	}
	if d := v.DiscoveryEvery.Duration; d < minDiscoveryEvery || d > maxDiscoveryEvery {
		fail("verification.discovery_every : %s hors limites, entre %s et %s attendu", d, minDiscoveryEvery, maxDiscoveryEvery)
	}
	if v.PerSecond < 1 || v.PerSecond > maxPerSecond {
		fail("verification.max_per_second : %d hors limites, entre 1 et %d attendu", v.PerSecond, maxPerSecond)
	}

	// Asking a public resolver would disclose the internal addresses.
	if s := c.ReverseDNS.Server.Addr; s.IsValid() && !private(netip.PrefixFrom(s, s.BitLen())) {
		fail("reverse_dns.server : %s interdit, serveur en adresse privée attendu", s)
	}
	if d := c.ReverseDNS.Every.Duration; d < minReverseEvery || d > maxReverseEvery {
		fail("reverse_dns.every : %s hors limites, entre %s et %s attendu", d, minReverseEvery, maxReverseEvery)
	}
	if c.Directory.Enabled() {
		errs = append(errs, c.Directory.validate()...)
	}
	if c.DHCPWindows.Enabled() {
		errs = append(errs, c.DHCPWindows.validate()...)
	}
	errs = append(errs, c.validateSNMP()...)
	errs = append(errs, c.validateThroughput()...)
	return errors.Join(append(errs, c.validateLinks()...)...)
}

func fullName(host string) bool {
	_, err := netip.ParseAddr(host)
	return err != nil && strings.Contains(host, ".") && !strings.HasSuffix(host, ".") && len(host) <= 253 && hostName.MatchString(host)
}

func validPath(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path }

// No value is quoted: a password could be in the wrong place.
func (d Directory) validate() (errs []error) {
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !fullName(d.Server) {
		fail("directory.server : nom complet du contrôleur attendu, sans ldaps:// ni port, exemple \"dc1.exemple.lan\"")
	}
	for _, a := range []struct {
		key string
		ip  netip.Addr
	}{{"address", d.Address.Addr}, {"dns_server", d.DNSServer.Addr}} {
		if !a.ip.IsValid() || !private(netip.PrefixFrom(a.ip, a.ip.BitLen())) {
			fail("directory.%s : adresse IP privée attendue", a.key)
		}
	}
	if dn, err := ldap.ParseDN(d.BaseDN); err != nil || len(dn.RDNs) == 0 {
		fail("directory.base_dn : nom distinctif attendu, exemple \"OU=Postes,DC=exemple,DC=lan\"")
	}
	if d.User == "" || len(d.User) > 255 || strings.TrimSpace(d.User) != d.User || !strings.ContainsAny(d.User, `@\=`) {
		fail("directory.bind_user : compte attendu sous la forme \"compte@exemple.lan\"")
	}
	if !validPath(d.PasswordFile) {
		fail("directory.password_file : chemin de fichier absolu et normalisé attendu")
	}
	if d.CAFile != "" && !validPath(d.CAFile) {
		fail("directory.ca_file : chemin de fichier absolu et normalisé attendu")
	}
	if v := d.Every.Duration; v < minDirectoryEvery || v > maxDirectoryEvery {
		fail("directory.every : %s hors limites, entre %s et %s attendu", v, minDirectoryEvery, maxDirectoryEvery)
	}
	return errs
}

func (s Sync) validate() (errs []error) {
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	// The host is not quoted: it could be a URL holding a secret.
	if !fullName(s.Host) {
		fail("sync.host : nom complet attendu, sans https:// ni port, exemple \"ingest.exemple.ts.net\"")
	}
	certificate := s.ClientCert != "" || s.ClientKey != ""
	switch {
	case certificate && s.TokenFile != "":
		fail("sync : client_cert et token_file s'excluent")
	case certificate && (s.ClientCert == "" || s.ClientKey == ""):
		fail("sync : client_cert et client_key vont ensemble")
	case !certificate && s.TokenFile == "":
		fail("sync : client_cert et client_key, ou token_file, obligatoires")
	}
	for _, f := range []struct{ key, path string }{
		{"client_cert", s.ClientCert}, {"client_key", s.ClientKey}, {"token_file", s.TokenFile}, {"ca_file", s.CAFile},
	} {
		if f.path != "" && !validPath(f.path) {
			fail("sync.%s : chemin de fichier absolu et normalisé attendu", f.key) // not quoted either
		}
	}
	return errs
}

// Linux limits interface names to 15 bytes.
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

func checkInterface(name string) error {
	if !interfaceName.MatchString(name) {
		return fmt.Errorf("nom d'interface invalide %q", name)
	}
	if name == "lo" {
		return fmt.Errorf("%q est la boucle locale et ne peut pas être observée", name)
	}
	return nil
}

// allowedRanges excludes public, loopback, link-local, multicast and
// carrier-grade NAT (used by Tailscale) destinations.
var allowedRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

func private(p netip.Prefix) bool {
	return slices.ContainsFunc(allowedRanges, func(r netip.Prefix) bool { return within(p, r) })
}

func checkSegment(p netip.Prefix) error {
	if !private(p) {
		return fmt.Errorf("%s interdit, réseau privé RFC 1918 ou fc00::/7 attendu", p)
	}
	minBits := minIPv4Bits
	if p.Addr().Is6() {
		minBits = minIPv6Bits
	}
	if p.Bits() < minBits {
		return fmt.Errorf("%s trop étendu, /%d au minimum", p, minBits)
	}
	return nil
}

func contained(p netip.Prefix, segments []Prefix) bool {
	for _, s := range segments {
		if within(p, s.Prefix) {
			return true
		}
	}
	return false
}

func within(inner, outer netip.Prefix) bool {
	return inner.Bits() >= outer.Bits() && outer.Contains(inner.Addr())
}
