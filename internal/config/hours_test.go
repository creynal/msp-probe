package config

import (
	"strings"
	"testing"
	"time"
)

const hoursLink = "[[links]]\nname = \"a\"\npath = \"lan\"\nprotocol = \"icmp\"\ntarget = \"192.168.1.1\"\n"

// withHours puts the time zone before the first section, as TOML requires.
func withHours(zone, lines string) string {
	return zone + "\n" + minimal + "\n" + hoursLink + lines
}

func TestHours(t *testing.T) {
	const paris = `timezone = "Europe/Paris"`
	for _, tt := range []struct {
		lines       string
		in, outside []string // UTC
	}{
		// Winter: one hour ahead of UTC. 2026-01-02 is a Friday.
		{`hours = "07:30-19:00"`, []string{"2026-01-02T06:30:00Z", "2026-01-02T17:59:59Z", "2026-01-04T12:00:00Z"},
			[]string{"2026-01-02T06:29:59Z", "2026-01-02T18:00:00Z"}},
		// Summer: two hours.
		{`hours = "07:30-19:00"`, []string{"2026-07-01T05:30:00Z"}, []string{"2026-07-01T05:29:59Z", "2026-07-01T17:00:00Z"}},
		// The day of the change, the clock on the wall decides.
		{`hours = "07:30-19:00"`, []string{"2026-03-29T05:30:00Z", "2026-10-25T06:30:00Z"}, []string{"2026-03-29T05:29:59Z", "2026-10-25T06:29:59Z"}},
		// The hour that happens twice counts twice, the one that does not exist never.
		{`hours = "02:00-03:00"`, []string{"2026-10-25T00:30:00Z", "2026-10-25T01:30:00Z"}, []string{"2026-03-29T00:59:59Z", "2026-03-29T01:00:00Z"}},
		{`days = ["mon", "fri"]`, []string{"2026-01-01T23:00:00Z", "2026-01-02T22:59:59Z", "2026-01-05T10:00:00Z"},
			[]string{"2026-01-01T22:59:59Z", "2026-01-02T23:00:00Z", "2026-01-04T10:00:00Z"}},
		// A night belongs to the day when it begins.
		{"hours = \"22:00-06:00\"\ndays = [\"fri\"]", []string{"2026-01-02T21:00:00Z", "2026-01-03T04:59:59Z"},
			[]string{"2026-01-02T20:59:59Z", "2026-01-02T03:00:00Z", "2026-01-03T05:00:00Z", "2026-01-03T21:30:00Z"}},
		{`hours = "20:00-24:00"`, []string{"2026-01-02T22:59:59Z"}, []string{"2026-01-02T23:00:00Z"}},
		{`hours = "20:00-00:00"`, []string{"2026-01-02T22:59:59Z"}, []string{"2026-01-02T23:00:00Z"}},
		{`hours = "00:00-24:00"`, []string{"2026-01-02T22:59:59Z", "2026-01-02T23:00:00Z"}, nil},
	} {
		cfg, err := Parse([]byte(withHours(paris, tt.lines)))
		if err != nil {
			t.Errorf("%s: %v", tt.lines, err)
			continue
		}
		active := cfg.Active(cfg.Links[0].Calendar)
		for want, list := range map[bool][]string{true: tt.in, false: tt.outside} {
			for _, s := range list {
				at, err := time.Parse(time.RFC3339, s)
				if err != nil {
					t.Fatal(err)
				}
				if active(at) != want {
					t.Errorf("%s at %s: want %v", tt.lines, s, want)
				}
			}
		}
	}
	cfg, err := Parse([]byte(withHours("", "")))
	if err != nil || cfg.Active(cfg.Links[0].Calendar) != nil {
		t.Errorf("without hours, the link is always measured: %v", err)
	}
	cfg, err = Parse([]byte(withHours(paris, "hours = \"07:30-19:00\"\ndays = [\"mon\", \"tue\"]")))
	if got := cfg.Links[0].Calendar.String(); err != nil || got != "07:30-19:00, mon tue" {
		t.Errorf("%q, %v", got, err)
	}
}

func TestHoursRejected(t *testing.T) {
	const paris = `timezone = "Europe/Paris"`
	throughput := "\n[[throughput]]\nname = \"b\"\npath = \"internet\"\ntarget = \"https://files.test/a\"\n"
	for _, tt := range []struct{ zone, lines, want string }{
		{"", `hours = "07:30-19:00"`, "timezone: required"},
		{"", `days = ["mon"]`, "timezone: required"},
		{"", throughput + `hours = "07:30-19:00"`, "timezone: required"},
		{`timezone = "Europe/Pariss"`, "", "timezone: unknown"},
		{`timezone = "Local"`, "", "timezone: unknown"},
		{paris, `hours = "7:30-19:00"`, "invalid hours"},
		{paris, `hours = "07:30"`, "invalid hours"},
		{paris, `hours = ""`, "invalid hours"},
		{paris, `hours = "07:60-19:00"`, "invalid hours"},
		{paris, `hours = "07:30-24:05"`, "invalid hours"},
		{paris, `hours = "24:00-07:00"`, "invalid hours"},
		{paris, `hours = "07:32-19:00"`, "multiples of 5 minutes"},
		{paris, `hours = "07:30-07:40"`, "at least 15 minutes"},
		{paris, `hours = "07:30-07:30"`, "at least 15 minutes"},
		{paris, `days = []`, "days: empty"},
		{paris, `days = ["monday"]`, "days: unknown"},
		{paris, `days = ["mon", "mon"]`, "days: duplicate"},
		{paris, throughput + `days = ["lundi"]`, "days: unknown"},
		{"", `every = "61m"`, "every"},
	} {
		if _, err := Parse([]byte(withHours(tt.zone, tt.lines))); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s %s: %v, want %s", tt.zone, tt.lines, err, tt.want)
		}
	}
	if _, err := Parse([]byte(withHours("", `every = "1h"`))); err != nil {
		t.Error(err)
	}
}
