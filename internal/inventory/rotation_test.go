package inventory

import (
	"database/sql"
	"testing"
)

const third = "0a:11:22:00:00:03"

func (o Observation) offers(types ...string) Observation {
	for _, t := range types {
		o.Services = append(o.Services, Service{Type: t, Instance: "x"})
	}
	return o
}

// announce is a device that says its name and its services.
func announce(minute int, mac, ip, name string) Observation {
	return seen(minute, mac, ip).attr("mdns", AttrName, name, Medium).offers("_smb._tcp", "_workstation._tcp")
}

func (f *fixture) mergeRules() (rules []string) {
	f.t.Helper()
	if err := f.s.Update(f.t.Context(), func(tx *sql.Tx) error {
		return each(f.t.Context(), tx, "SELECT merge_rule FROM devices WHERE merged_into IS NOT NULL ORDER BY id", func(rows *sql.Rows) error {
			var rule string
			err := rows.Scan(&rule)
			rules = append(rules, rule)
			return err
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return rules
}

func TestPrivateMACRotationMerges(t *testing.T) {
	f := newFixture(t)
	const ip = "192.168.1.20"
	first := f.apply(announce(0, private, ip, "den-nas"))
	f.apply(announce(10, private, ip, "den-nas"))
	f.apply(announce(13, rotated, ip, "DEN-NAS.local"))
	f.apply(announce(42, rotated, ip, "den-nas"))
	f.want(2) // the former address may still come back
	if r := f.apply(announce(43, rotated, ip, "den-nas")); r.Device != first.Device {
		t.Error("the oldest identity was not kept")
	}
	d := f.want(1)[0]
	if len(d.Interfaces) != 2 || len(d.Addresses) != 1 || d.Addresses[0].Conflict || !d.FirstSeen.Equal(at(0)) || !d.LastSeen.Equal(at(43)) {
		t.Errorf("device = %+v", d)
	}
	// The next one follows the same device.
	f.apply(announce(45, third, ip, "den-nas"))
	if r := f.apply(announce(80, third, ip, "den-nas")); r.Device != first.Device {
		t.Error("the second change was not followed")
	}
	f.want(1)
	if rules := f.mergeRules(); len(rules) != 2 || rules[0] != MergePrivateMAC || rules[1] != MergePrivateMAC {
		t.Errorf("rules = %q", rules)
	}
}

// Entries left by changes that happened before the rule existed.
func TestPrivateMACRotationsCatchUp(t *testing.T) {
	f := newFixture(t)
	const ip = "192.168.1.20"
	f.apply(announce(0, private, ip, "den-nas"))
	f.apply(announce(3, rotated, ip, "den-nas"))
	f.apply(announce(6, third, ip, "den-nas"))
	f.apply(announce(40, third, ip, "den-nas"))
	f.apply(announce(41, third, ip, "den-nas"))
	f.want(1)
}

func TestPrivateMACRotationDoubts(t *testing.T) {
	const ip, name = "192.168.1.20", "den-nas"
	old := announce(10, private, ip, name)
	for label, list := range map[string][]Observation{
		"generic name":        {announce(10, private, ip, "iPhone"), announce(13, rotated, ip, "iPhone"), announce(50, rotated, ip, "iPhone")},
		"numbered generic":    {announce(10, private, ip, "iPad-2"), announce(13, rotated, ip, "iPad-2"), announce(50, rotated, ip, "iPad-2")},
		"other name":          {old, announce(13, rotated, ip, "attic-nas"), announce(50, rotated, ip, "attic-nas")},
		"other address":       {old, announce(13, rotated, "192.168.1.21", name), announce(50, rotated, "192.168.1.21", name)},
		"address taken later": {old, announce(13, rotated, "192.168.1.21", name), announce(90, rotated, ip, name)},
		"other segment":       {old, announce(13, rotated, ip, name).on("eth1"), announce(50, rotated, ip, name).on("eth1")},
		"both active":         {old, announce(13, rotated, ip, name), announce(15, private, ip, name), announce(50, rotated, ip, name)},
		"long silence":        {old, announce(75, rotated, ip, name), announce(120, rotated, ip, name)},
		"former public":       {announce(10, macA, ip, name), announce(13, rotated, ip, name), announce(50, rotated, ip, name)},
		"new public":          {old, announce(13, macA, ip, name), announce(50, macA, ip, name)},
		"strong identifier":   {announce(10, private, ip, name).id("serial", "S1"), announce(13, rotated, ip, name), announce(50, rotated, ip, name)},
		"no common service":   {seen(10, private, ip).attr("mdns", AttrName, name, Medium), announce(13, rotated, ip, name), announce(50, rotated, ip, name)},
		"other model": {announce(10, private, ip, name).attr("mdns", AttrModel, "A", Medium),
			announce(13, rotated, ip, name).attr("mdns", AttrModel, "B", Medium), announce(50, rotated, ip, name)},
		"name given by a lease": {seen(10, private, ip).attr("dhcp_windows", AttrName, name, Low).offers("_smb._tcp", "_workstation._tcp"),
			announce(13, rotated, ip, name), announce(50, rotated, ip, name)},
	} {
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			for _, o := range list {
				f.apply(o)
			}
			f.want(2)
		})
	}
	t.Run("name held by a third device", func(t *testing.T) {
		f := newFixture(t)
		f.apply(old)
		f.apply(announce(12, macA, "192.168.1.30", name))
		f.apply(announce(13, rotated, ip, name))
		f.apply(announce(50, rotated, ip, name))
		f.want(3)
	})
	t.Run("address used by a third device between", func(t *testing.T) {
		f := newFixture(t)
		f.apply(old)
		f.apply(seen(11, macA, ip))
		f.apply(announce(13, rotated, ip, name))
		f.apply(announce(50, rotated, ip, name))
		f.want(3)
	})
}

func TestStrongIdentifierMergeRule(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA).id("serial", "S1"))
	f.apply(seen(2, macB))
	f.apply(seen(3, macB).id("serial", "S1"))
	f.want(1)
	if rules := f.mergeRules(); len(rules) != 1 || rules[0] != MergeIdentifier {
		t.Errorf("rules = %q", rules)
	}
}
