package config

import (
	"fmt"
	"time"
)

// DHCPWindows imports a file exported by a Windows DHCP server. The probe
// never connects to that server.
type DHCPWindows struct {
	File   string   `toml:"file"`
	Scopes []Prefix `toml:"scopes"`  // absent: inventory.segments
	MaxAge Duration `toml:"max_age"` // of the export
}

const (
	defaultLeaseAge = 24 * time.Hour
	minLeaseAge     = time.Hour
	maxLeaseAge     = 7 * 24 * time.Hour
)

// Enabled reports whether the section is present.
func (d DHCPWindows) Enabled() bool {
	return d.File != "" || d.Scopes != nil || d.MaxAge.Duration != defaultLeaseAge
}

func (d DHCPWindows) validate() (errs []error) {
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf("dhcp_windows."+format, args...)) }
	if !validPath(d.File) {
		fail("file: expected a clean absolute file path")
	}
	ipv4 := false
	for i, p := range d.Scopes {
		if !p.Addr().Is4() {
			fail("scopes: %s is not an IPv4 network", p)
		} else if err := checkSegment(p.Prefix); err != nil {
			fail("scopes: %w", err)
		}
		ipv4 = ipv4 || p.Addr().Is4()
		for _, other := range d.Scopes[:i] {
			if p.Overlaps(other.Prefix) {
				fail("scopes: %s and %s overlap", other, p)
			}
		}
	}
	if !ipv4 {
		fail("scopes: at least one IPv4 network of the site is required")
	}
	if v := d.MaxAge.Duration; v < minLeaseAge || v > maxLeaseAge {
		fail("max_age: %s out of range, expected %s to %s", v, minLeaseAge, maxLeaseAge)
	}
	return errs
}
