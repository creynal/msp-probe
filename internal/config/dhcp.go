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
		fail("file : chemin de fichier absolu et normalisé attendu")
	}
	ipv4 := false
	for i, p := range d.Scopes {
		if !p.Addr().Is4() {
			fail("scopes : %s n'est pas un réseau IPv4", p)
		} else if err := checkSegment(p.Prefix); err != nil {
			fail("scopes : %w", err)
		}
		ipv4 = ipv4 || p.Addr().Is4()
		for _, other := range d.Scopes[:i] {
			if p.Overlaps(other.Prefix) {
				fail("scopes : %s et %s se chevauchent", other, p)
			}
		}
	}
	if !ipv4 {
		fail("scopes : au moins un réseau IPv4 du site est obligatoire")
	}
	if v := d.MaxAge.Duration; v < minLeaseAge || v > maxLeaseAge {
		fail("max_age : %s hors limites, entre %s et %s attendu", v, minLeaseAge, maxLeaseAge)
	}
	return errs
}
