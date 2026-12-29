package config

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// SNMP is a managed device to read. The probe never writes to it.
type SNMP struct {
	Name          string   `toml:"name"`
	Address       Address  `toml:"address"` // always on port 161
	Version       string   `toml:"version"` // "3" by default; "2c" must be asked for
	User          string   `toml:"user"`
	AuthProtocol  string   `toml:"auth_protocol"`
	AuthFile      string   `toml:"auth_password_file"`
	PrivProtocol  string   `toml:"priv_protocol"`
	PrivFile      string   `toml:"priv_password_file"`
	CommunityFile string   `toml:"community_file"` // version 2c only
	Tables        bool     `toml:"tables"`         // what it knows of the other devices
	Every         Duration `toml:"every"`
}

const (
	SNMPVersion3  = "3"
	SNMPVersion2c = "2c"

	maxSNMP          = 32
	defaultSNMPEvery = 5 * time.Minute
	minSNMPEvery     = time.Minute
	maxSNMPEvery     = time.Hour
)

func (c *Config) prepareSNMP() {
	for i := range c.SNMP {
		s := &c.SNMP[i]
		if s.Every.Duration == 0 {
			s.Every.Duration = defaultSNMPEvery
		}
		if s.Version == "" {
			s.Version = SNMPVersion3
		}
		if s.Version == SNMPVersion3 {
			if s.AuthProtocol == "" {
				s.AuthProtocol = "sha256"
			}
			if s.PrivProtocol == "" {
				s.PrivProtocol = "aes"
			}
		}
	}
}

// Nothing but valid names and addresses is quoted: a secret could be in the
// wrong place.
func (c Config) validateSNMP() (errs []error) {
	if len(c.SNMP) > maxSNMP {
		errs = append(errs, fmt.Errorf("snmp : %d équipements, maximum %d", len(c.SNMP), maxSNMP))
	}
	names, addresses := make(map[string]bool), make(map[netip.Addr]bool)
	for i, s := range c.SNMP {
		where := fmt.Sprintf("snmp[%d]", i+1)
		fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+"."+format, args...)) }
		if !linkName.MatchString(s.Name) {
			fail("name : 1 à 32 minuscules, chiffres, « - » ou « _ » attendus")
		} else if where = fmt.Sprintf("snmp %q", s.Name); names[s.Name] {
			fail("name : en double")
		}
		names[s.Name] = true

		if ip := s.Address.Addr; !ip.IsValid() || !private(netip.PrefixFrom(ip, ip.BitLen())) {
			fail("address : adresse IP privée attendue")
		} else if err := c.CheckDestination("", ip); err != nil {
			fail("address : %w", err)
		} else if addresses[ip] {
			fail("address : %s en double", ip)
		}
		addresses[s.Address.Addr] = true

		switch s.Version {
		case SNMPVersion3:
			if s.User == "" || len(s.User) > 32 || strings.TrimSpace(s.User) != s.User {
				fail("user : compte SNMPv3 de 1 à 32 caractères attendu")
			}
			if s.AuthProtocol != "sha" && s.AuthProtocol != "sha256" && s.AuthProtocol != "sha512" {
				fail("auth_protocol : sha, sha256 ou sha512 attendu")
			}
			if s.PrivProtocol != "aes" && s.PrivProtocol != "aes256" && s.PrivProtocol != "aes256c" {
				fail("priv_protocol : aes, aes256 ou aes256c attendu")
			}
			if !validPath(s.AuthFile) {
				fail("auth_password_file : chemin de fichier absolu et normalisé attendu")
			}
			if !validPath(s.PrivFile) {
				fail("priv_password_file : chemin de fichier absolu et normalisé attendu")
			}
			if s.CommunityFile != "" {
				fail("community_file : réservé à version = \"2c\", à demander explicitement")
			}
		case SNMPVersion2c:
			if !validPath(s.CommunityFile) {
				fail("community_file : chemin de fichier absolu et normalisé attendu")
			}
			if s.User+s.AuthProtocol+s.AuthFile+s.PrivProtocol+s.PrivFile != "" {
				fail("version : \"2c\" n'utilise ni compte ni mot de passe, seulement community_file")
			}
		default:
			fail("version : \"3\" ou \"2c\" attendu")
		}
		if d := s.Every.Duration; d < minSNMPEvery || d > maxSNMPEvery {
			fail("every : %s hors limites, entre %s et %s attendu", d, minSNMPEvery, maxSNMPEvery)
		}
	}
	return errs
}
