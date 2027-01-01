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
	Calendar
}

const (
	pathLAN = "lan"

	maxLinks     = 50
	maxLinkEvery = time.Hour // at least one probe in each period sent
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
		return fmt.Errorf("%s is not a usable unicast address", ip)
	case slices.ContainsFunc(meshRanges, in):
		return fmt.Errorf("%s belongs to Tailscale, reserved for sync", ip)
	case slices.ContainsFunc(c.Inventory.Exclusions, func(t Target) bool { return in(t.Prefix) }):
		return fmt.Errorf("%s is excluded by inventory.exclusions", ip)
	case path == pathLAN && segment < 0:
		return fmt.Errorf("%s is not in any declared segment, required for path %q", ip, pathLAN)
	}
	if segment >= 0 && ip.Is4() {
		// The network and broadcast addresses would reach every device.
		if p := c.Inventory.Segments[segment].Prefix; p.Bits() < 31 && (ip == p.Addr() || !p.Contains(ip.Next())) {
			return fmt.Errorf("%s designates the whole segment %s", ip, p)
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
		errs = append(errs, fmt.Errorf("links: %d links, at most %d", len(c.Links), maxLinks))
	}
	names := make(map[string]bool)
	for i, l := range c.Links {
		where := fmt.Sprintf("links[%d]", i+1)
		if linkName.MatchString(l.Name) {
			where = fmt.Sprintf("links %q", l.Name)
		}
		fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+": "+format, args...)) }
		if !linkName.MatchString(l.Name) {
			fail("name: invalid %q, expected 1 to 32 lowercase letters, digits, \"-\" or \"_\"", l.Name)
		} else if names[l.Name] {
			fail("name: duplicate")
		}
		names[l.Name] = true
		if !slices.Contains(linkPaths, l.Path) {
			fail("path: unknown %q, expected: %s", l.Path, strings.Join(linkPaths, ", "))
		}
		if l.Interface != "" {
			if err := checkInterface(l.Interface); err != nil {
				fail("interface: %w", err)
			}
		}
		limits, ok := linkProtocols[l.Protocol]
		if !ok {
			fail("protocol: unknown %q, expected: icmp, dns or https", l.Protocol)
			continue
		}
		if err := c.checkLinkTarget(l); err != nil {
			fail("target: %w", err)
		}
		if l.Protocol == "dns" && (len(l.Query) > 253 || !hostName.MatchString(l.Query)) {
			fail("query: the DNS name to ask for is required, got %q", l.Query)
		} else if l.Protocol != "dns" && l.Query != "" {
			fail("query: only for protocol dns")
		}
		if d := l.Every.Duration; d < limits.minEvery || d > maxLinkEvery {
			fail("every: %s out of range, expected %s to %s", d, limits.minEvery, maxLinkEvery)
		}
		if err := l.Calendar.validate(); err != nil {
			fail("%w", err)
		}
		if d := l.Timeout.Duration; d < minTimeout || d > maxTimeout || d >= l.Every.Duration {
			fail("timeout: %s out of range, expected %s to %s, and less than every", d, minTimeout, maxTimeout)
		}
	}
	return errs
}

func (c Config) checkLinkTarget(l Link) error {
	if l.Protocol != "https" {
		ip, err := netip.ParseAddr(l.Target)
		if err != nil {
			return fmt.Errorf("expected an IP address, got %q", l.Target)
		}
		return c.CheckDestination(l.Path, ip)
	}
	// The URL is not quoted: it could contain a secret.
	u, err := url.Parse(l.Target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("expected an https:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("expected a URL without account, parameter or fragment")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid port")
		}
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		return c.CheckDestination(l.Path, ip)
	}
	if len(u.Hostname()) > 253 || !hostName.MatchString(u.Hostname()) {
		return errors.New("invalid host name")
	}
	return nil
}
