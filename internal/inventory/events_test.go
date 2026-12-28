package inventory

import (
	"database/sql"
	"fmt"
	"testing"
)

func (f *fixture) events() string {
	f.t.Helper()
	list := ""
	if err := f.s.Update(f.t.Context(), func(tx *sql.Tx) error {
		return each(f.t.Context(), tx, "SELECT type, device_id, at FROM events ORDER BY id", func(rows *sql.Rows) error {
			var kind string
			var device, ms int64
			err := rows.Scan(&kind, &device, &ms)
			list += fmt.Sprintf("%s %d %d;", kind, device, int(fromMillis(ms).Sub(at(0)).Minutes()))
			return err
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return list
}

func (f *fixture) wantEvents(want string) {
	f.t.Helper()
	if got := f.events(); got != want {
		f.t.Errorf("events = %q, want %q", got, want)
	}
}

func TestNewDeviceIsAnnouncedOnce(t *testing.T) {
	f := newFixture(t)
	lease := Observation{Source: "dhcp", Kind: Documentary, ObservedAt: at(1), Segment: "eth0", MAC: macA}
	f.apply(lease.attr("dhcp", AttrDHCPLease, "192.168.1.10", Medium))
	f.wantEvents("") // a lease does not prove presence
	f.apply(seen(2, macA))
	f.apply(seen(3, macA, "192.168.1.10"))
	f.apply(seen(1, macA)) // late
	f.wantEvents("device_new 1 2;")

	// Neither a restart nor a long absence makes it new again.
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.open()
	f.apply(seen(60*24*30, macA))
	f.wantEvents("device_new 1 2;")

	// A directory entry merged with a sighting: still one event.
	f.apply(Observation{Source: "ldap", Kind: Documentary, ObservedAt: at(4)}.id("ad", "X"))
	f.apply(seen(5, macB))
	f.apply(seen(6, macB).id("ad", "X"))
	f.want(2)
	f.apply(seen(7, macB))
	f.wantEvents("device_new 1 2;device_new 3 5;")
}

func TestNewDeviceEventIsTransactional(t *testing.T) {
	f := newFixture(t)
	failure := fmt.Errorf("refused")
	if err := f.s.Update(t.Context(), func(tx *sql.Tx) error {
		if _, err := Apply(t.Context(), tx, seen(1, macA)); err != nil {
			return err
		}
		return failure
	}); err != failure {
		t.Fatal(err)
	}
	f.wantEvents("")
	f.apply(seen(2, macA))
	f.wantEvents("device_new 1 2;")
}
