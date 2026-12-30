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
		errs = append(errs, fmt.Errorf("snmp: %d devices, at most %d", len(c.SNMP), maxSNMP))
	}
	names, addresses := make(map[string]bool), make(map[netip.Addr]bool)
	for i, s := range c.SNMP {
		where := fmt.Sprintf("snmp[%d]", i+1)
		fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+"."+format, args...)) }
		if !linkName.MatchString(s.Name) {
			fail("name: expected 1 to 32 lowercase letters, digits, \"-\" or \"_\"")
		} else if where = fmt.Sprintf("snmp %q", s.Name); names[s.Name] {
			fail("name: duplicate")
		}
		names[s.Name] = true

		if ip := s.Address.Addr; !ip.IsValid() || !private(netip.PrefixFrom(ip, ip.BitLen())) {
			fail("address: expected a private IP address")
		} else if err := c.CheckDestination("", ip); err != nil {
			fail("address: %w", err)
		} else if addresses[ip] {
			fail("address: duplicate %s", ip)
		}
		addresses[s.Address.Addr] = true

		switch s.Version {
		case SNMPVersion3:
			if s.User == "" || len(s.User) > 32 || strings.TrimSpace(s.User) != s.User {
				fail("user: expected an SNMPv3 account of 1 to 32 characters")
			}
			if s.AuthProtocol != "sha" && s.AuthProtocol != "sha256" && s.AuthProtocol != "sha512" {
				fail("auth_protocol: expected sha, sha256 or sha512")
			}
			if s.PrivProtocol != "aes" && s.PrivProtocol != "aes256" && s.PrivProtocol != "aes256c" {
				fail("priv_protocol: expected aes, aes256 or aes256c")
			}
			if !validPath(s.AuthFile) {
				fail("auth_password_file: expected a clean absolute file path")
			}
			if !validPath(s.PrivFile) {
				fail("priv_password_file: expected a clean absolute file path")
			}
			if s.CommunityFile != "" {
				fail("community_file: only with version = \"2c\", to be set explicitly")
			}
		case SNMPVersion2c:
			if !validPath(s.CommunityFile) {
				fail("community_file: expected a clean absolute file path")
			}
			if s.User+s.AuthProtocol+s.AuthFile+s.PrivProtocol+s.PrivFile != "" {
				fail("version: \"2c\" uses no account or password, only community_file")
			}
		default:
			fail("version: expected \"3\" or \"2c\"")
		}
		if d := s.Every.Duration; d < minSNMPEvery || d > maxSNMPEvery {
			fail("every: %s out of range, expected %s to %s", d, minSNMPEvery, maxSNMPEvery)
		}
	}
	return errs
}
