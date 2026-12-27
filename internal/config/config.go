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
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// ModeLocal keeps every result on the probe: no enrolment, no transmission.
const ModeLocal = "local"

const (
	maxFileSize = 1 << 20

	defaultStateDir    = "/var/lib/probe"
	defaultRecentAfter = 15 * time.Minute
	minRecentAfter     = time.Minute
	maxRecentAfter     = 7 * 24 * time.Hour // local history target

	minIPv4Bits = 16
	minIPv6Bits = 48
)

// Config is the validated content of the configuration file.
type Config struct {
	Mode      string    `toml:"mode"`
	Storage   Storage   `toml:"storage"`
	Inventory Inventory `toml:"inventory"`
}

// Storage locates local data.
type Storage struct {
	StateDir string `toml:"state_dir"`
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
		Storage:   Storage{StateDir: defaultStateDir},
		Inventory: Inventory{RecentAfter: Duration{defaultRecentAfter}},
	}
	if err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&cfg); err != nil {
		return Config{}, describe(err)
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
	case "":
		fail("mode : valeur obligatoire, %q attendu", ModeLocal)
	default:
		fail("mode : valeur %q non prise en charge, %q attendu", c.Mode, ModeLocal)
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
	return errors.Join(errs...)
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

func checkSegment(p netip.Prefix) error {
	allowed := false
	for _, r := range allowedRanges {
		allowed = allowed || within(p, r)
	}
	if !allowed {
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
