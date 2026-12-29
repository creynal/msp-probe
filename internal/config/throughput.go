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
		errs = append(errs, fmt.Errorf("throughput : %d cibles, maximum %d", len(c.Throughput), maxThroughput))
	}
	names := make(map[string]bool)
	for i, t := range c.Throughput {
		where := fmt.Sprintf("throughput[%d]", i+1)
		fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+" : "+format, args...)) }
		if !linkName.MatchString(t.Name) {
			fail("name : 1 à 32 minuscules, chiffres, « - » ou « _ » attendus")
		} else if where = fmt.Sprintf("throughput %q", t.Name); names[t.Name] {
			fail("name : en double")
		}
		names[t.Name] = true
		if !slices.Contains(linkPaths, t.Path) {
			fail("path : attendu : %s", strings.Join(linkPaths, ", "))
		}
		if t.Interface != "" {
			if err := checkInterface(t.Interface); err != nil {
				fail("interface : %w", err)
			}
		}
		if err := c.checkLinkTarget(Link{Path: t.Path, Protocol: "https", Target: t.Target}); err != nil {
			fail("target : %w", err)
		} else if u, err := url.Parse(t.Target); err == nil && c.Sync.Host != "" && strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), c.Sync.Host) {
			fail("target : l'API d'ingestion ne sert pas aux tests de débit")
		}
		if d := t.Every.Duration; d < minThroughputEvery || d > maxThroughputEvery {
			fail("every : %s hors limites, entre %s et %s attendu", d, minThroughputEvery, maxThroughputEvery)
		}
		if n := t.MaxMegabytes; n < 1 || n > maxDownload {
			fail("max_megabytes : %d hors limites, de 1 à %d attendu", n, maxDownload)
		}
		if d := t.MaxDuration.Duration; d < minDownloadTime || d > maxDownloadTime {
			fail("max_duration : %s hors limites, entre %s et %s attendu", d, minDownloadTime, maxDownloadTime)
		}
	}
	return errs
}
