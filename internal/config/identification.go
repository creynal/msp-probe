package config

import (
	"errors"
	"fmt"
	"reflect"
	"time"
)

// Identification asks the devices that remain unknown, or incomplete, what
// their usual services say of themselves. It is off without a section. The
// ports are fixed.
type Identification struct {
	Enabled *bool    `toml:"enabled"`
	SSH     bool     `toml:"ssh"`
	IPP     bool     `toml:"ipp"`
	HTTP    bool     `toml:"http"`
	SMB     bool     `toml:"smb"`   // off by default: watched by the EDR
	RDP     bool     `toml:"rdp"`   // the same
	After   Duration `toml:"after"` // observation by the other methods first
	Every   Duration `toml:"every"` // before asking the same service again
	Calendar
}

const (
	defaultIdentifyAfter = 24 * time.Hour
	minIdentifyAfter     = time.Hour
	maxIdentifyAfter     = 7 * 24 * time.Hour
	defaultIdentifyEvery = 7 * 24 * time.Hour
	minIdentifyEvery     = 24 * time.Hour
	maxIdentifyEvery     = 30 * 24 * time.Hour
)

func defaultIdentification() Identification {
	return Identification{SSH: true, IPP: true, HTTP: true, After: Duration{defaultIdentifyAfter}, Every: Duration{defaultIdentifyEvery}}
}

// Active reports whether the probe may contact the services of the devices.
func (i Identification) Active() bool { return i.Enabled != nil && *i.Enabled }

// Protocols lists those allowed, the most discreet first.
func (i Identification) Protocols() []string {
	var out []string
	for _, p := range []struct {
		name    string
		allowed bool
	}{{"ssh", i.SSH}, {"ipp", i.IPP}, {"http", i.HTTP}, {"smb", i.SMB}, {"rdp", i.RDP}} {
		if p.allowed {
			out = append(out, p.name)
		}
	}
	return out
}

func (i Identification) validate() (errs []error) {
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if i.Enabled == nil {
		if !reflect.DeepEqual(i, defaultIdentification()) {
			fail("identification.enabled: required, expected true or false")
		}
		return errs
	}
	if len(i.Protocols()) == 0 {
		errs = append(errs, errors.New("identification: no protocol left, use enabled = false instead"))
	}
	if d := i.After.Duration; d < minIdentifyAfter || d > maxIdentifyAfter {
		fail("identification.after: %s out of range, expected %s to %s", d, minIdentifyAfter, maxIdentifyAfter)
	}
	if d := i.Every.Duration; d < minIdentifyEvery || d > maxIdentifyEvery {
		fail("identification.every: %s out of range, expected %s to %s", d, minIdentifyEvery, maxIdentifyEvery)
	}
	if err := i.Calendar.validate(); err != nil {
		fail("identification.%w", err)
	}
	return errs
}
