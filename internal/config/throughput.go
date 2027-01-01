package config

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Throughput is a file to download periodically. There is none by default.
type Throughput struct {
	Name         string   `toml:"name"`
	Path         string   `toml:"path"` // expected path, see linkPaths
	Target       string   `toml:"target"`
	Interface    string   `toml:"interface"` // empty: follow the routes of the host
	Every        Duration `toml:"every"`
	MaxMegabytes int      `toml:"max_megabytes"` // of 10^6 bytes
	MaxDuration  Duration `toml:"max_duration"`
	Calendar
}

const (
	maxThroughput          = 4
	defaultThroughputEvery = 24 * time.Hour
	minThroughputEvery     = time.Hour
	maxThroughputEvery     = 7 * 24 * time.Hour
	defaultDownload        = 50
	maxDownload            = 1000
	defaultDownloadTime    = 10 * time.Second
	minDownloadTime        = time.Second
	maxDownloadTime        = time.Minute
)

// DailyMegabytes is the most that the test may receive in a day.
func (t Throughput) DailyMegabytes() int {
	return int((24*time.Hour + t.Every.Duration - 1) / t.Every.Duration * time.Duration(t.MaxMegabytes))
}

func (c *Config) prepareThroughput() {
	for i := range c.Throughput {
		t := &c.Throughput[i]
		if t.Every.Duration == 0 {
			t.Every.Duration = defaultThroughputEvery
		}
		if t.MaxMegabytes == 0 {
			t.MaxMegabytes = defaultDownload
		}
		if t.MaxDuration.Duration == 0 {
			t.MaxDuration.Duration = defaultDownloadTime
		}
	}
}

func (c Config) validateThroughput() (errs []error) {
	if len(c.Throughput) > maxThroughput {
		errs = append(errs, fmt.Errorf("throughput: %d targets, at most %d", len(c.Throughput), maxThroughput))
	}
	names := make(map[string]bool)
	for i, t := range c.Throughput {
		where := fmt.Sprintf("throughput[%d]", i+1)
		fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+": "+format, args...)) }
		if !linkName.MatchString(t.Name) {
			fail("name: expected 1 to 32 lowercase letters, digits, \"-\" or \"_\"")
		} else if where = fmt.Sprintf("throughput %q", t.Name); names[t.Name] {
			fail("name: duplicate")
		}
		names[t.Name] = true
		if !slices.Contains(linkPaths, t.Path) {
			fail("path: expected: %s", strings.Join(linkPaths, ", "))
		}
		if t.Interface != "" {
			if err := checkInterface(t.Interface); err != nil {
				fail("interface: %w", err)
			}
		}
		if err := c.checkLinkTarget(Link{Path: t.Path, Protocol: "https", Target: t.Target}); err != nil {
			fail("target: %w", err)
		} else if u, err := url.Parse(t.Target); err == nil && c.Sync.Host != "" && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), c.Sync.Host) {
			fail("target: the ingestion API is not for throughput tests")
		}
		if d := t.Every.Duration; d < minThroughputEvery || d > maxThroughputEvery {
			fail("every: %s out of range, expected %s to %s", d, minThroughputEvery, maxThroughputEvery)
		}
		if err := t.Calendar.validate(); err != nil {
			fail("%w", err)
		}
		if n := t.MaxMegabytes; n < 1 || n > maxDownload {
			fail("max_megabytes: %d out of range, expected 1 to %d", n, maxDownload)
		}
		if d := t.MaxDuration.Duration; d < minDownloadTime || d > maxDownloadTime {
			fail("max_duration: %s out of range, expected %s to %s", d, minDownloadTime, maxDownloadTime)
		}
	}
	return errs
}
