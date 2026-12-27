package inventory

import (
	"database/sql"
	"fmt"
	"testing"
)

func TestLocations(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA, "192.168.1.10", "192.168.1.11"))
	f.apply(seen(2, macB, "192.168.1.10"))                // took the address over
	f.apply(seen(3, private, "192.168.1.12").on("eth1"))  // private address on its segment
	f.apply(seen(4, macC))                                // no address
	f.apply(seen(5, "00:11:22:00:00:0d", "192.168.1.13")) // two cards: the latest one
	f.apply(seen(5, "00:11:22:00:00:0d").id("serial", "S"))
	f.apply(seen(6, "00:11:22:00:00:0e").id("serial", "S"))
	leased := Observation{Source: "dhcp", Kind: Documentary, ObservedAt: at(7), Segment: "eth0", MAC: "00:11:22:00:00:0f"}
	f.apply(leased.attr("dhcp", AttrDHCPLease, "192.168.1.14", Medium))

	var got []string
	if err := f.s.Update(t.Context(), func(tx *sql.Tx) error {
		list, err := Locations(t.Context(), tx)
		for _, l := range list {
			got = append(got, fmt.Sprintf("%s %s %s %d", l.Segment, l.IP, l.MAC, int(l.LastSeen.Sub(at(0)).Minutes())))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"eth0 192.168.1.11 " + macA + " 1",
		"eth0 192.168.1.10 " + macB + " 2",
		"eth1 192.168.1.12 " + private + " 3",
		"eth0 192.168.1.13 00:11:22:00:00:0e 6",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
