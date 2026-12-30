package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/inventory"
)

func TestInventoryTable(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	seen := func(d time.Duration) *time.Time { at := ago(d); return &at }
	value := func(s string) inventory.Value { return inventory.Value{Evidence: inventory.Evidence{Value: s}} }
	table := inventoryTable(&inventorySnapshot{GeneratedAt: now, Devices: []inventory.Device{
		{Type: "unknown", State: inventory.StateStale, LastSeen: seen(3 * time.Hour),
			Addresses: []inventory.Address{{IP: "192.168.1.2", LastSeen: ago(3 * time.Hour)}}},
		{Type: "unknown", State: inventory.StateExternal},
		{Type: "printer", State: inventory.StateRecent, LastSeen: seen(time.Minute),
			Interfaces: []inventory.Interface{
				{MAC: "00:11:22:00:00:01", LastSeen: ago(time.Hour)}, {MAC: "00:11:22:00:00:02", LastSeen: ago(time.Minute)}},
			Addresses: []inventory.Address{
				{IP: "fe80::1", LastSeen: now},
				{IP: "192.168.1.100", LastSeen: ago(time.Minute)},
				{IP: "192.168.1.50", LastSeen: ago(time.Hour)},
				{IP: "192.168.1.60", LastSeen: now, Reassigned: true}},
			Attributes: map[string]inventory.Value{
				inventory.AttrName:   value("Étage\x1b[2J\t1\n\u202e" + strings.Repeat("x", 60)),
				inventory.AttrVendor: value("Test"), inventory.AttrModel: value("M 1")}},
		{Type: "workstation", State: inventory.StateRecent, LastSeen: seen(time.Minute),
			Addresses: []inventory.Address{{IP: "192.168.1.9", LastSeen: now}}},
		{Type: "phone", State: inventory.StateRecent, LastSeen: seen(time.Minute),
			Addresses: []inventory.Address{{IP: "fe80::2", LastSeen: now}}},
	}})
	lines := strings.Split(strings.TrimSuffix(table, "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("%d lines, want a header and 5 devices:\n%s", len(lines), table)
	}
	// The recent ones first, then by address.
	columns := regexp.MustCompile(` {2,}`)
	for i, want := range [][]string{
		{"NOM", "TYPE", "CONSTRUCTEUR", "MODÈLE", "IP", "MAC", "VU"},
		{"-", "workstation", "-", "-", "192.168.1.9", "-", "il y a 1 min"},
		{"Étage[2J1" + strings.Repeat("x", 30) + "…", "printer", "Test", "M 1", "192.168.1.100", "00:11:22:00:00:02", "il y a 1 min"},
		{"-", "phone", "-", "-", "fe80::2", "-", "il y a 1 min"},
		{"-", "unknown", "-", "-", "192.168.1.2", "-", "il y a 3 h 00 min"},
		{"-", "unknown", "-", "-", "-", "-", "-"},
	} {
		if got := columns.Split(lines[i], -1); !slices.Equal(got, want) {
			t.Errorf("line %d = %q, want %q", i, got, want)
		}
	}
	// Names come from the network: they must not drive the terminal.
	if strings.ContainsAny(table, "\x1b\t\u202e") {
		t.Errorf("control characters in %q", table)
	}
	// Columns are aligned, accents included.
	column := func(line, word string) int { return len([]rune(line[:strings.Index(line, word)])) }
	if a, b, c := column(lines[0], "TYPE"), column(lines[1], "workstation"), column(lines[2], "printer"); a != b || b != c {
		t.Errorf("type columns at %d, %d and %d:\n%s", a, b, c, table)
	}
}
