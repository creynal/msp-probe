package inventory

import (
	"database/sql"
	"net/netip"
	"testing"
)

func attempt(minute int, mac, protocol, outcome string) Observation {
	return Observation{Source: protocol, Kind: Documentary, ObservedAt: at(minute), Segment: "eth0", MAC: mac, Attempt: Attempt{protocol, outcome}}
}

func TestAttempts(t *testing.T) {
	f := newFixture(t)
	device := f.apply(seen(0, macA, "192.168.1.10")).Device
	f.apply(attempt(5, macA, "ssh", "closed"))
	f.apply(attempt(3, macA, "ssh", "silent")) // late: does not replace
	f.apply(attempt(7, macA, "http", "answered"))
	if d := f.want(1)[0]; d.DocumentedAt != nil {
		t.Errorf("a service without an answer documents the device: %v", d.DocumentedAt)
	}
	check := func() {
		t.Helper()
		if err := f.s.Update(t.Context(), func(tx *sql.Tx) error {
			all, err := Attempts(t.Context(), tx)
			if err != nil {
				return err
			}
			if got := all[device]; len(all) != 1 || len(got) != 2 || !got["ssh"].Equal(at(5)) || !got["http"].Equal(at(7)) {
				t.Errorf("attempts = %v", all)
			}
			n, err := CountAttempts(t.Context(), tx)
			if len(n) != 2 || n["closed"] != 1 || n["answered"] != 1 {
				t.Errorf("counts = %v", n)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check()

	// They follow the device when two are merged.
	f.apply(seen(8, macB).id("serial", "S1"))
	f.apply(attempt(4, macA, "ssh", "silent"))
	f.apply(seen(9, macA).id("serial", "S1"))
	f.want(1)
	check()
}

func TestHolds(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("192.168.1.10")
	holds := func(segment, mac string) (ok bool) {
		t.Helper()
		if err := f.s.Update(t.Context(), func(tx *sql.Tx) (err error) {
			ok, err = Holds(t.Context(), tx, segment, mac, ip)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	f.apply(seen(0, macA, "192.168.1.10"))
	if !holds("eth0", macA) || holds("eth1", macA) || holds("eth0", macB) {
		t.Error("wrong holder of the address")
	}
	f.apply(seen(1, macB, "192.168.1.10"))
	if holds("eth0", macA) || !holds("eth0", macB) {
		t.Error("the address moved to another device")
	}
}
