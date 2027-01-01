package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // a minimal system has no time zones
)

// Calendar tells when a target is measured or contacted: always if it is empty.
type Calendar struct {
	Hours Hours    `toml:"hours"`
	Days  []string `toml:"days"` // see weekDays
}

// Hours is a period of the day, in minutes since midnight on the wall clock.
// It may go past midnight: End is then before Start.
type Hours struct{ Start, End int }

const (
	// hoursStep keeps each measurement window entirely in or out. All the
	// current time zones are shifted by a multiple of it.
	hoursStep = 5
	minHours  = 15
	dayLength = 24 * 60
)

// weekDays are in the order of time.Weekday.
var weekDays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// UnmarshalText implements encoding.TextUnmarshaler.
func (h *Hours) UnmarshalText(text []byte) error {
	from, to, _ := strings.Cut(string(text), "-")
	start, ok1 := minutes(from)
	end, ok2 := minutes(to)
	switch {
	case !ok1 || !ok2 || start == dayLength:
		return fmt.Errorf("invalid hours %q, example: \"07:30-19:00\"", text)
	case start%hoursStep != 0 || end%hoursStep != 0:
		return fmt.Errorf("hours %q: expected multiples of %d minutes", text, hoursStep)
	case start == end || (end-start+dayLength)%dayLength < minHours && end-start != dayLength:
		return fmt.Errorf("hours %q: expected at least %d minutes", text, minHours)
	}
	*h = Hours{start, end}
	return nil
}

// minutes reads "HH:MM", up to "24:00".
func minutes(text string) (int, bool) {
	if text == "24:00" {
		return dayLength, true
	}
	t, err := time.Parse("15:04", text)
	return t.Hour()*60 + t.Minute(), err == nil && len(text) == len("15:04")
}

// Always tells that nothing limits the measurements.
func (c Calendar) Always() bool { return c.Hours == Hours{} && c.Days == nil }

// String describes the calendar for people.
func (c Calendar) String() string {
	var parts []string
	if h := c.Hours; h != (Hours{}) {
		parts = append(parts, fmt.Sprintf("%02d:%02d-%02d:%02d", h.Start/60, h.Start%60, h.End/60, h.End%60))
	}
	if c.Days != nil {
		parts = append(parts, strings.Join(c.Days, " "))
	}
	return strings.Join(parts, ", ")
}

// Active returns the function that tells whether to measure at a given
// instant, nil for always. The configuration is valid.
func (c Config) Active(calendar Calendar) func(time.Time) bool {
	if calendar.Always() {
		return nil
	}
	zone, err := time.LoadLocation(c.Timezone)
	if err != nil {
		zone = time.UTC // refused by validate
	}
	h := calendar.Hours
	return func(t time.Time) bool {
		t = t.In(zone)
		minute, day := t.Hour()*60+t.Minute(), t.Weekday()
		switch {
		case h == Hours{}:
		case h.Start < h.End:
			if minute < h.Start || minute >= h.End {
				return false
			}
		case minute < h.End: // since the day before
			day = (day + 6) % 7
		case minute < h.Start:
			return false
		}
		return calendar.Days == nil || slices.Contains(calendar.Days, weekDays[day])
	}
}

func (c Calendar) validate() error {
	if c.Days != nil && len(c.Days) == 0 {
		return errors.New("days: empty, remove it for every day")
	}
	for i, d := range c.Days {
		if !slices.Contains(weekDays, d) {
			return fmt.Errorf("days: unknown %q, expected: mon, tue, wed, thu, fri, sat, sun", d)
		}
		if slices.Contains(c.Days[:i], d) {
			return fmt.Errorf("days: duplicate %q", d)
		}
	}
	return nil
}

func (c Config) validateTimezone() error {
	if c.Timezone == "" {
		limited := slices.ContainsFunc(c.Links, func(l Link) bool { return !l.Always() }) ||
			slices.ContainsFunc(c.Throughput, func(t Throughput) bool { return !t.Always() }) ||
			!c.Identification.Always()
		if limited {
			return errors.New("timezone: required by hours and days, example: \"Europe/Paris\"")
		}
		return nil
	}
	// "Local" would depend on the machine, often set to UTC.
	if _, err := time.LoadLocation(c.Timezone); err != nil || c.Timezone == "Local" {
		return fmt.Errorf("timezone: unknown %q, example: \"Europe/Paris\"", c.Timezone)
	}
	return nil
}
