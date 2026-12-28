package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Link is a target whose quality is measured.
type Link struct {
	Name      string   `toml:"name"`
	Path      string   `toml:"path"` // expected path, see linkPaths
	Protocol  string   `toml:"protocol"`
	Target    string   `toml:"target"`    // address, or URL for HTTPS
	Query     string   `toml:"query"`     // DNS only
	Interface string   `toml:"interface"` // empty: follow the routes of the host
	Every     Duration `toml:"every"`
	Timeout   Duration `toml:"timeout"`
}

const (
	pathLAN = "lan"

	maxLinks     = 50
	maxLinkEvery = 5 * time.Minute // at least one probe in each window
	minTimeout   = 100 * time.Millisecond
	maxTimeout   = 30 * time.Second
)

var linkPaths = []string{pathLAN, "inter_vlan", "vpn", "internet"}

var linkProtocols = map[string]struct{ every, minEvery, timeout time.Duration }{
	"icmp":  {30 * time.Second, 5 * time.Second, 2 * time.Second},
	"dns":   {time.Minute, 10 * time.Second, 3 * time.Second},
	"https": {time.Minute, 30 * time.Second, 10 * time.Second},
}

var (
	linkName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	hostName = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?$`)
)

// meshRanges belong to Tailscale: links never use the transport of the
// probe, nor target another probe.
var meshRanges = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// CheckDestination refuses the addresses that a link may not reach. It also
// applies to those that a name resolves to.
func (c Config) CheckDestination(path string, ip netip.Addr) error {
	in := func(p netip.Prefix) bool { return p.Contains(ip) }
	segment := slices.IndexFunc(c.Inventory.Segments, func(p Prefix) bool { return in(p.Prefix) })
	switch {
	case !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast():
		return fmt.Errorf("%s n'est pas une adresse individuelle utilisable", ip)
	case slices.ContainsFunc(meshRanges, in):
		return fmt.Errorf("%s appartient à Tailscale, réservé à la synchronisation", ip)
	case slices.ContainsFunc(c.Inventory.Exclusions, func(t Target) bool { return in(t.Prefix) }):
		return fmt.Errorf("%s est exclue par inventory.exclusions", ip)
	case path == pathLAN && segment < 0:
		return fmt.Errorf("%s n'appartient à aucun segment déclaré, exigé pour le chemin %q", ip, pathLAN)
	}
	if segment >= 0 && ip.Is4() {
		// The network and broadcast addresses would reach every device.
		if p := c.Inventory.Segments[segment].Prefix; p.Bits() < 31 && (ip == p.Addr() || !p.Contains(ip.Next())) {
			return fmt.Errorf("%s désigne tout le segment %s", ip, p)
		}
	}
	return nil
}

// prepareLinks applies the defaults, which depend on the protocol.
func (c *Config) prepareLinks() {
	for i := range c.Links {
		l := &c.Links[i]
		defaults := linkProtocols[l.Protocol]
		if l.Every.Duration == 0 {
			l.Every.Duration = defaults.every
		}
		if l.Timeout.Duration == 0 {
			l.Timeout.Duration = min(defaults.timeout, l.Every.Duration/2)
		}
	}
}

func (c Config) validateLinks() []error {
	var errs []error
	if len(c.Links) > maxLinks {
		errs = append(errs, fmt.Errorf("links : %d liens, maximum %d", len(c.Links), maxLinks))
	}
	names := make(map[string]bool)
	for i, l := range c.Links {
		where := fmt.Sprintf("links[%d]", i+1)
		if linkName.MatchString(l.Name) {
			where = fmt.Sprintf("links %q", l.Name)
		}
		fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+" : "+format, args...)) }
		if !linkName.MatchString(l.Name) {
			fail("name : %q invalide, 1 à 32 minuscules, chiffres, « - » ou « _ » attendus", l.Name)
		} else if names[l.Name] {
			fail("name : en double")
		}
		names[l.Name] = true
		if !slices.Contains(linkPaths, l.Path) {
			fail("path : %q inconnu, attendu : %s", l.Path, strings.Join(linkPaths, ", "))
		}
		if l.Interface != "" {
			if err := checkInterface(l.Interface); err != nil {
				fail("interface : %w", err)
			}
		}
		limits, ok := linkProtocols[l.Protocol]
		if !ok {
			fail("protocol : %q inconnu, attendu : icmp, dns ou https", l.Protocol)
			continue
		}
		if err := c.checkLinkTarget(l); err != nil {
			fail("target : %w", err)
		}
		if l.Protocol == "dns" && (len(l.Query) > 253 || !hostName.MatchString(l.Query)) {
			fail("query : nom DNS à demander obligatoire, reçu %q", l.Query)
		} else if l.Protocol != "dns" && l.Query != "" {
			fail("query : réservé au protocole dns")
		}
		if d := l.Every.Duration; d < limits.minEvery || d > maxLinkEvery {
			fail("every : %s hors limites, entre %s et %s attendu", d, limits.minEvery, maxLinkEvery)
		}
		if d := l.Timeout.Duration; d < minTimeout || d > maxTimeout || d >= l.Every.Duration {
			fail("timeout : %s hors limites, entre %s et %s attendu, et inférieur à every", d, minTimeout, maxTimeout)
		}
	}
	return errs
}

func (c Config) checkLinkTarget(l Link) error {
	if l.Protocol != "https" {
		ip, err := netip.ParseAddr(l.Target)
		if err != nil {
			return fmt.Errorf("adresse IP attendue, reçu %q", l.Target)
		}
		return c.CheckDestination(l.Path, ip)
	}
	// The URL is not quoted: it could contain a secret.
	u, err := url.Parse(l.Target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("URL https:// attendue")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("URL sans compte, paramètre ni fragment attendue")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("port invalide")
		}
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		return c.CheckDestination(l.Path, ip)
	}
	if len(u.Hostname()) > 253 || !hostName.MatchString(u.Hostname()) {
		return errors.New("nom d'hôte invalide")
	}
	return nil
}
