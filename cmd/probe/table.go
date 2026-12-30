package main

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/creynal/msp-probe/internal/inventory"
)

// maxCell keeps a long announced name from breaking the table.
const maxCell = 40

// tableStates is the order of the table.
var tableStates = []inventory.State{inventory.StateRecent, inventory.StateStale, inventory.StateExternal, inventory.StateUndetermined}

var deviceStateLabels = map[inventory.State]string{
	inventory.StateRecent:       "récent",
	inventory.StateStale:        "ancien",
	inventory.StateExternal:     "source externe",
	inventory.StateUndetermined: "indéterminé",
}

// inventoryTable is a summary for a person: one line per device, with its
// current address and card. The JSON document has everything.
func inventoryTable(s *inventorySnapshot) string {
	type row struct {
		rank  int
		ip    netip.Addr
		cells []string
	}
	var rows []row
	for _, d := range s.Devices {
		r := row{rank: slices.Index(tableStates, d.State), ip: currentIP(d.Addresses)}
		seen, ip, mac := "", "", ""
		if d.LastSeen != nil {
			seen = age(s.GeneratedAt, *d.LastSeen)
		}
		if r.ip.IsValid() {
			ip = r.ip.String()
		}
		if len(d.Interfaces) > 0 {
			mac = slices.MaxFunc(d.Interfaces, func(a, b inventory.Interface) int { return a.LastSeen.Compare(b.LastSeen) }).MAC
		}
		r.cells = []string{deviceStateLabels[d.State], seen, ip, d.Type, d.Attributes[inventory.AttrName].Value,
			d.Attributes[inventory.AttrVendor].Value, d.Attributes[inventory.AttrModel].Value, mac}
		rows = append(rows, r)
	}
	slices.SortStableFunc(rows, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), compareIP(a.ip, b.ip))
	})

	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	write := func(cells []string) { w.Write([]byte(strings.Join(cells, "\t") + "\n")) }
	write([]string{"ÉTAT", "VU IL Y A", "IP", "TYPE", "NOM", "CONSTRUCTEUR", "MODÈLE", "MAC"})
	for _, r := range rows {
		for i := range r.cells {
			r.cells[i] = cell(r.cells[i])
		}
		write(r.cells)
	}
	w.Flush()
	return b.String()
}

// currentIP prefers IPv4, then an address not taken by another device since,
// then the latest.
func currentIP(list []inventory.Address) netip.Addr {
	var ip netip.Addr
	var reassigned bool
	var seen time.Time
	for _, a := range list {
		candidate, err := netip.ParseAddr(a.IP)
		if err != nil {
			continue
		}
		better := a.LastSeen.After(seen)
		if a.Reassigned != reassigned {
			better = reassigned
		}
		if candidate.Is4() != ip.Is4() {
			better = candidate.Is4()
		}
		if !ip.IsValid() || better {
			ip, reassigned, seen = candidate, a.Reassigned, a.LastSeen
		}
	}
	return ip
}

// compareIP puts devices without address last.
func compareIP(a, b netip.Addr) int {
	if a.IsValid() != b.IsValid() {
		return -a.Compare(b)
	}
	return a.Compare(b)
}

// cell makes a value announced by the network safe for a terminal.
func cell(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s))
	if s == "" {
		return "-"
	}
	if r := []rune(s); len(r) > maxCell {
		return string(r[:maxCell-1]) + "…"
	}
	return s
}
