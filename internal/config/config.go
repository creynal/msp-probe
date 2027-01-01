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
	Mode           string         `toml:"mode"`
	Timezone       string         `toml:"timezone"` // of the hours and days, e.g. "Europe/Paris"
	Storage        Storage        `toml:"storage"`
	Inventory      Inventory      `toml:"inventory"`
	Verification   Verification   `toml:"verification"`
	ReverseDNS     ReverseDNS     `toml:"reverse_dns"`
	Directory      Directory      `toml:"directory"`
	DHCPWindows    DHCPWindows    `toml:"dhcp_windows"`
	Identification Identification `toml:"identification"`
	SNMP           []SNMP         `toml:"snmp"`
	Links          []Link         `toml:"links"`
	Throughput     []Throughput   `toml:"throughput"`
	Sync           Sync           `toml:"sync"`
}

// Sync designates the private API and the place of the probe. Without a
// certificate or a token, the API recognizes a probe by its identity in the
// private network.
type Sync struct {
	Host       string `toml:"host"` // the port and the path are fixed
	Customer   string `toml:"customer"`
	Site       string `toml:"site"`
	ClientCert string `toml:"client_cert"` // optional, with client_key, or else token_file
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
		return fmt.Errorf("invalid address %q, example: \"192.168.1.1\"", text)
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
		return fmt.Errorf("invalid duration %q, example: \"15m\"", text)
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
		return fmt.Errorf("invalid network %q, example: \"192.168.1.0/24\"", text)
	}
	if v != v.Masked() {
		return fmt.Errorf("invalid network %q, did you mean %q?", text, v.Masked())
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
	data, err := ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return Parse(data)
}

// ReadFile reads a document of reasonable size, without checking it.
func ReadFile(path string) ([]byte, error) {
	// Checked before opening: opening a FIFO would block.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("file too large, at most %d bytes", maxFileSize)
	}
	return data, nil
}

// Parse decodes and validates a TOML document. Unknown keys are errors.
func Parse(data []byte) (Config, error) {
	cfg := Config{
		Storage:   Storage{StateDir: defaultStateDir, MaxMegabytes: defaultMegabytes},
		Inventory: Inventory{RecentAfter: Duration{defaultRecentAfter}},
		Verification: Verification{
			DiscoveryEvery: Duration{defaultDiscoveryEvery}, PerSecond: defaultPerSecond,
		},
		ReverseDNS:     ReverseDNS{Every: Duration{defaultReverseEvery}},
		Directory:      Directory{Every: Duration{defaultDirectoryEvery}},
		DHCPWindows:    DHCPWindows{MaxAge: Duration{defaultLeaseAge}},
		Identification: defaultIdentification(),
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
			errs = append(errs, fmt.Errorf("line %d: unknown key %q", line, strings.Join(strict.Errors[i].Key(), ".")))
		}
		return errors.Join(errs...)
	}
	var decode *toml.DecodeError
	if errors.As(err, &decode) {
		line, _ := decode.Position()
		return fmt.Errorf("line %d: %w", line, err)
	}
	return err
}

func (c Config) validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	switch c.Mode {
	case ModeLocal:
		if c.Sync != (Sync{}) {
			fail("sync: section without effect in mode %q, remove it", ModeLocal)
		}
	case ModeSync:
		errs = append(errs, c.Sync.validate()...)
	case "":
		fail("mode: required, expected %q or %q", ModeLocal, ModeSync)
	default:
		fail("mode: unsupported value %q, expected %q or %q", c.Mode, ModeLocal, ModeSync)
	}

	if n := c.Storage.MaxMegabytes; n < minMegabytes || n > maxMegabytes {
		errs = append(errs, fmt.Errorf("storage.max_megabytes: %d out of range, expected %d to %d", n, minMegabytes, maxMegabytes))
	}
	if dir := c.Storage.StateDir; !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		fail("storage.state_dir: expected a clean absolute path, got %q", dir)
	}

	inv := c.Inventory
	if len(inv.Interfaces) == 0 {
		fail("inventory.interfaces: at least one interface is required")
	}
	seen := make(map[string]bool)
	for _, name := range inv.Interfaces {
		if err := checkInterface(name); err != nil {
			fail("inventory.interfaces: %w", err)
		} else if seen[name] {
			fail("inventory.interfaces: duplicate %q", name)
		}
		seen[name] = true
	}

	if len(inv.Segments) == 0 {
		fail("inventory.segments: at least one network is required")
	}
	for i, segment := range inv.Segments {
		if err := checkSegment(segment.Prefix); err != nil {
			fail("inventory.segments: %w", err)
		}
		for _, other := range inv.Segments[:i] {
			if segment.Overlaps(other.Prefix) {
				fail("inventory.segments: %s and %s overlap", other, segment)
			}
		}
	}
	for _, exclusion := range inv.Exclusions {
		if !contained(exclusion.Prefix, inv.Segments) {
			fail("inventory.exclusions: %s is not in any declared segment", exclusion)
		}
	}

	if d := inv.RecentAfter.Duration; d < minRecentAfter || d > maxRecentAfter {
		fail("inventory.recent_after: %s out of range, expected %s to %s", d, minRecentAfter, maxRecentAfter)
	}

	v := c.Verification
	if d := v.KnownEvery.Duration; d != 0 && (d < minKnownEvery || d > maxKnownEvery) {
		fail("verification.known_every: %s out of range, expected %s to %s", d, minKnownEvery, maxKnownEvery)
	}
	for i, p := range v.DiscoverySegments {
		switch {
		case !p.Addr().Is4():
			fail("verification.discovery_segments: %s is not an IPv4 network", p)
		case !contained(p.Prefix, inv.Segments):
			fail("verification.discovery_segments: %s is not in any declared segment", p)
		case p.Bits() < minDiscoveryBits:
			fail("verification.discovery_segments: %s too large, /%d at least", p, minDiscoveryBits)
		}
		for _, other := range v.DiscoverySegments[:i] {
			if p.Overlaps(other.Prefix) {
				fail("verification.discovery_segments: %s and %s overlap", other, p)
			}
		}
	}
	if d := v.DiscoveryEvery.Duration; d < minDiscoveryEvery || d > maxDiscoveryEvery {
		fail("verification.discovery_every: %s out of range, expected %s to %s", d, minDiscoveryEvery, maxDiscoveryEvery)
	}
	if v.PerSecond < 1 || v.PerSecond > maxPerSecond {
		fail("verification.max_per_second: %d out of range, expected 1 to %d", v.PerSecond, maxPerSecond)
	}

	// Asking a public resolver would disclose the internal addresses.
	if s := c.ReverseDNS.Server.Addr; s.IsValid() && !private(netip.PrefixFrom(s, s.BitLen())) {
		fail("reverse_dns.server: %s forbidden, expected a server with a private address", s)
	}
	if d := c.ReverseDNS.Every.Duration; d < minReverseEvery || d > maxReverseEvery {
		fail("reverse_dns.every: %s out of range, expected %s to %s", d, minReverseEvery, maxReverseEvery)
	}
	if c.Directory.Enabled() {
		errs = append(errs, c.Directory.validate()...)
	}
	if c.DHCPWindows.Enabled() {
		errs = append(errs, c.DHCPWindows.validate()...)
	}
	errs = append(errs, c.Identification.validate()...)
	if err := c.validateTimezone(); err != nil {
		errs = append(errs, err)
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
		fail("directory.server: expected the full name of the controller, without ldaps:// or port, example: \"dc1.example.lan\"")
	}
	for _, a := range []struct {
		key string
		ip  netip.Addr
	}{{"address", d.Address.Addr}, {"dns_server", d.DNSServer.Addr}} {
		if !a.ip.IsValid() || !private(netip.PrefixFrom(a.ip, a.ip.BitLen())) {
			fail("directory.%s: expected a private IP address", a.key)
		}
	}
	if dn, err := ldap.ParseDN(d.BaseDN); err != nil || len(dn.RDNs) == 0 {
		fail("directory.base_dn: expected a distinguished name, example: \"OU=Computers,DC=example,DC=lan\"")
	}
	if d.User == "" || len(d.User) > 255 || strings.TrimSpace(d.User) != d.User || !strings.ContainsAny(d.User, `@\=`) {
		fail("directory.bind_user: expected an account such as \"account@example.lan\"")
	}
	if !validPath(d.PasswordFile) {
		fail("directory.password_file: expected a clean absolute file path")
	}
	if d.CAFile != "" && !validPath(d.CAFile) {
		fail("directory.ca_file: expected a clean absolute file path")
	}
	if v := d.Every.Duration; v < minDirectoryEvery || v > maxDirectoryEvery {
		fail("directory.every: %s out of range, expected %s to %s", v, minDirectoryEvery, maxDirectoryEvery)
	}
	return errs
}

func (s Sync) validate() (errs []error) {
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	// The host is not quoted: it could be a URL holding a secret.
	if !fullName(s.Host) {
		fail("sync.host: expected a full name, without https:// or port, example: \"ingest.example.ts.net\"")
	}
	for _, v := range []struct{ key, slug string }{{"customer", s.Customer}, {"site", s.Site}} {
		if !validSlug(v.slug) {
			fail("sync.%s: expected a slug of at most 63 lowercase letters, digits and hyphens, example: \"acme\"", v.key)
		}
	}
	certificate := s.ClientCert != "" || s.ClientKey != ""
	switch {
	case certificate && s.TokenFile != "":
		fail("sync: client_cert and token_file are mutually exclusive")
	case certificate && (s.ClientCert == "" || s.ClientKey == ""):
		fail("sync: client_cert and client_key go together")
	}
	for _, f := range []struct{ key, path string }{
		{"client_cert", s.ClientCert}, {"client_key", s.ClientKey}, {"token_file", s.TokenFile}, {"ca_file", s.CAFile},
	} {
		if f.path != "" && !validPath(f.path) {
			fail("sync.%s: expected a clean absolute file path", f.key) // not quoted either
		}
	}
	return errs
}

// Linux limits interface names to 15 bytes.
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

func checkInterface(name string) error {
	if !interfaceName.MatchString(name) {
		return fmt.Errorf("invalid interface name %q", name)
	}
	if name == "lo" {
		return fmt.Errorf("%q is the loopback interface and cannot be observed", name)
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
		return fmt.Errorf("%s forbidden, expected a private network, RFC 1918 or fc00::/7", p)
	}
	minBits := minIPv4Bits
	if p.Addr().Is6() {
		minBits = minIPv6Bits
	}
	if p.Bits() < minBits {
		return fmt.Errorf("%s too large, /%d at least", p, minBits)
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
