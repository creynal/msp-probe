package inventory

import (
	"database/sql"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/store"
)

const (
	macA    = "00:11:22:00:00:0a"
	macB    = "00:11:22:00:00:0b"
	macC    = "00:11:22:00:00:0c"
	private = "02:11:22:00:00:01"
	rotated = "06:11:22:00:00:02"
)

func at(minute int) time.Time {
	return time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC).Add(time.Duration(minute) * time.Minute)
}

// seen builds a LAN observation made on eth0.
func seen(minute int, mac string, ips ...string) Observation {
	o := Observation{Source: "arp", Kind: Presence, ObservedAt: at(minute), Segment: "eth0", MAC: mac}
	for _, ip := range ips {
		o.IPs = append(o.IPs, netip.MustParseAddr(ip))
	}
	return o
}

func (o Observation) on(segment string) Observation { o.Segment = segment; return o }
func (o Observation) id(kind, value string) Observation {
	o.ExternalIDs = append(o.ExternalIDs, ExternalID{Kind: kind, Value: value})
	return o
}
func (o Observation) attr(source, name, value string, c Confidence) Observation {
	o.Source = source
	o.Attributes = append(o.Attributes, Attribute{Name: name, Value: value, Confidence: c, Rule: "test"})
	return o
}

type fixture struct {
	t   *testing.T
	dir string
	s   *store.Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	t.Parallel()
	f := &fixture{t: t, dir: t.TempDir() + "/s"}
	f.open()
	t.Cleanup(func() { f.s.Close() })
	return f
}

func (f *fixture) open() {
	f.t.Helper()
	s, err := store.Open(f.t.Context(), f.dir, func() time.Time { return at(0) })
	if err != nil {
		f.t.Fatal(err)
	}
	f.s = s
}

func (f *fixture) apply(o Observation) Result {
	f.t.Helper()
	var r Result
	if err := f.s.Update(f.t.Context(), func(tx *sql.Tx) (err error) {
		r, err = Apply(f.t.Context(), tx, o)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) devices() []Device {
	f.t.Helper()
	var d []Device
	if err := f.s.Update(f.t.Context(), func(tx *sql.Tx) (err error) {
		d, err = Read(f.t.Context(), tx, Freshness{Now: at(60), RecentAfter: 15 * time.Minute, Listened: map[string][]Interval{"eth0": {{at(0), at(60)}}}})
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return d
}

func (f *fixture) want(n int) []Device {
	f.t.Helper()
	d := f.devices()
	if len(d) != n {
		text, _ := json.MarshalIndent(d, "", " ")
		f.t.Fatalf("%d devices, want %d:\n%s", len(d), n, text)
	}
	return d
}

func TestRepeatedObservationUpdatesOneDevice(t *testing.T) {
	f := newFixture(t)
	first := f.apply(seen(1, macA, "192.168.1.10").attr("mdns", AttrName, "pc", Medium))
	if !first.Created {
		t.Error("first observation did not report a new device")
	}
	for _, minute := range []int{5, 5, 3} { // repeated, then late
		if r := f.apply(seen(minute, strings.ToUpper(macA), "192.168.1.10").attr("mdns", AttrName, "pc", Medium)); r.Created || r.Device != first.Device {
			t.Errorf("minute %d: %+v, want known device %v", minute, r, first.Device)
		}
	}
	d := f.want(1)[0]
	if !d.FirstSeen.Equal(at(1)) || !d.LastSeen.Equal(at(5)) {
		t.Errorf("seen from %v to %v", d.FirstSeen, d.LastSeen)
	}
	if len(d.Interfaces) != 1 || d.Interfaces[0].MAC != macA || len(d.Addresses) != 1 {
		t.Errorf("unexpected identifiers: %+v", d)
	}
	name := d.Attributes[AttrName]
	if name.Value != "pc" || name.Source != "mdns" || name.Confidence != Medium || name.Rule != "test" || !name.ObservedAt.Equal(at(5)) || len(name.Conflicts) != 0 {
		t.Errorf("name = %+v", name)
	}
}

func TestReassignedIPKeepsDevicesApart(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA, "192.168.1.10"))
	f.apply(seen(9, macB, "192.168.1.10"))
	d := f.want(2)
	if a := d[0].Addresses[0]; !a.Reassigned || a.Conflict || !a.LastSeen.Equal(at(1)) {
		t.Errorf("previous holder: %+v", a)
	}
	if b := d[1].Addresses[0]; b.Reassigned || b.Conflict {
		t.Errorf("new holder: %+v", b)
	}
	if !d[0].LastSeen.Equal(at(1)) {
		t.Error("previous holder was refreshed by the new one")
	}
	// A late observation of the old holder does not take the address back.
	f.apply(seen(2, macA, "192.168.1.10"))
	if d := f.want(2); !d[0].Addresses[0].Reassigned || d[1].Addresses[0].Reassigned {
		t.Error("late observation took the address back")
	}
}

func TestDuplicateIPIsAConflict(t *testing.T) {
	f := newFixture(t)
	for minute := range 6 {
		f.apply(seen(minute, []string{macA, macB}[minute%2], "192.168.1.10"))
	}
	for _, d := range f.want(2) {
		if len(d.Addresses) != 1 || !d.Addresses[0].Conflict {
			t.Errorf("addresses = %+v, want one conflicting address", d.Addresses)
		}
	}
}

func TestSameIPOnTwoSegments(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA, "192.168.1.10"))
	f.apply(seen(2, macB, "192.168.1.10").on("eth0.20"))
	for _, d := range f.want(2) {
		if a := d.Addresses[0]; a.Reassigned || a.Conflict {
			t.Errorf("segments were mixed: %+v", a)
		}
	}
}

func TestPrivateMACRotation(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, private, "192.168.1.20").attr("mdns", AttrName, "phone", Medium))
	f.apply(seen(2, private, "192.168.1.20"))
	f.apply(seen(9, rotated, "192.168.1.20").attr("mdns", AttrName, "phone", Medium))
	for _, d := range f.want(2) {
		if !d.Interfaces[0].Private || d.Interfaces[0].Segment != "eth0" {
			t.Errorf("interface = %+v, want private and tied to eth0", d.Interfaces[0])
		}
	}
	// A private MAC only means something on its own segment.
	f.apply(seen(10, private).on("eth0.20"))
	f.want(3)
	// A universal MAC follows the device between segments.
	f.apply(seen(11, macA))
	f.apply(seen(12, macA).on("eth0.20"))
	f.want(4)
}

func TestSameNameDoesNotMerge(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA).attr("dhcp", AttrName, "PC-ACCUEIL", Medium))
	f.apply(seen(2, macB).attr("dhcp", AttrName, "PC-ACCUEIL", Medium))
	f.want(2)
}

func TestTwoInterfaces(t *testing.T) {
	t.Run("strong identifier known first", func(t *testing.T) {
		f := newFixture(t)
		f.apply(seen(1, macA).id("serial", "S1"))
		f.apply(seen(2, macB).id("serial", "S1"))
		if d := f.want(1)[0]; len(d.Interfaces) != 2 {
			t.Errorf("interfaces = %+v", d.Interfaces)
		}
	})
	t.Run("interfaces known first", func(t *testing.T) {
		f := newFixture(t)
		oldest := f.apply(seen(1, macA, "192.168.1.10").attr("mdns", AttrName, "nas", Medium))
		f.apply(seen(2, macB, "192.168.1.11").attr("mdns", AttrName, "nas", Medium))
		f.want(2)
		f.apply(seen(3, macA).id("serial", "S1"))
		merged := f.apply(seen(4, macB).id("serial", "S1"))
		d := f.want(1)[0]
		if merged.Device != oldest.Device || d.UUID != oldest.Device || merged.Created {
			t.Errorf("merge did not keep the oldest identity: %+v", merged)
		}
		if len(d.Interfaces) != 2 || len(d.Addresses) != 2 || !d.FirstSeen.Equal(at(1)) || !d.LastSeen.Equal(at(4)) {
			t.Errorf("merge lost data: %+v", d)
		}
		if name := d.Attributes[AttrName]; !name.ObservedAt.Equal(at(2)) || len(name.Conflicts) != 0 {
			t.Errorf("name = %+v", name)
		}
		if r := f.apply(seen(5, macB)); r.Device != oldest.Device {
			t.Error("second interface no longer resolves to the merged device")
		}
	})
}

func TestDockingStation(t *testing.T) {
	f := newFixture(t)
	// The dock MAC (C) follows whichever laptop is plugged in.
	x := f.apply(seen(1, macA).id("ad_object_guid", "X"))
	y := f.apply(seen(2, macB).id("ad_object_guid", "Y"))
	f.apply(seen(3, macC)) // dock seen before any laptop is identified on it
	f.want(3)
	if r := f.apply(seen(4, macC).id("ad_object_guid", "X")); r.Device != x.Device {
		t.Errorf("dock on X resolved to %v", r.Device)
	}
	if r := f.apply(seen(5, macC).id("ad_object_guid", "Y")); r.Device != y.Device {
		t.Errorf("dock on Y resolved to %v", r.Device)
	}
	d := f.want(2)
	for _, device := range d {
		for _, i := range device.Interfaces {
			if i.Shared != (i.MAC == macC) {
				t.Errorf("interface %+v: wrong shared flag", i)
			}
		}
	}
	if !d[0].LastSeen.Equal(at(4)) {
		t.Errorf("X last seen %v", d[0].LastSeen)
	}
}

func TestContradictoryIdentifierIsNotAttached(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA).id("serial", "S1"))
	if r := f.apply(seen(2, macA).id("serial", "S2")); !r.Created {
		t.Error("a different serial number was attached to a known device")
	}
	f.want(2)
}

func TestAttributeSelectionAndConflicts(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA).attr("ldap", AttrOS, "Windows 11", High))
	f.apply(seen(5, macA).attr("dhcp", AttrOS, "Linux", Low))
	f.apply(seen(1, macA).attr("mdns", AttrName, "pc-1.local", Medium))
	f.apply(seen(2, macA).attr("dhcp", AttrName, "PC-1", Medium))
	f.apply(seen(3, macA).attr("mdns", AttrModel, "old", Medium))
	f.apply(seen(4, macA).attr("mdns", AttrModel, "new", Medium))
	d := f.want(1)[0]

	os := d.Attributes[AttrOS]
	if os.Value != "Windows 11" || len(os.Conflicts) != 1 || os.Conflicts[0].Value != "Linux" || os.Conflicts[0].Source != "dhcp" {
		t.Errorf("os = %+v, want the reliable value and one conflict", os)
	}
	if name := d.Attributes[AttrName]; name.Value != "PC-1" || len(name.Conflicts) != 0 {
		t.Errorf("name = %+v, want the most recent value without conflict", name)
	}
	if model := d.Attributes[AttrModel]; model.Value != "new" || len(model.Conflicts) != 0 {
		t.Errorf("model = %+v, want a plain replacement", model)
	}

	// A value that only lacks details contradicts nothing.
	f.apply(seen(5, macA).attr("dhcp", AttrOS, "Windows", Medium))
	f.apply(seen(5, macA).attr("mdns", AttrOS, "Windows 11 Pro", Medium))
	if os := f.want(1)[0].Attributes[AttrOS]; os.Value != "Windows 11" || len(os.Conflicts) != 1 {
		t.Errorf("os = %+v", os)
	}

	// The same source going back and forth is a conflict, not a rename.
	f.apply(seen(6, macA).attr("mdns", AttrModel, "old", Medium))
	if model := f.want(1)[0].Attributes[AttrModel]; model.Value != "old" || len(model.Conflicts) != 1 {
		t.Errorf("model = %+v, want a conflict", model)
	}
}

func TestRolesAccumulate(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA).attr("ndp", AttrRole, "ipv6_router", Medium))
	f.apply(seen(2, macA).attr("dhcp", AttrRole, "dhcp_server", Medium))
	d := f.want(1)[0]
	if len(d.Roles) != 2 || d.Roles[0].Value != "dhcp_server" || d.Roles[1].Value != "ipv6_router" {
		t.Errorf("roles = %+v", d.Roles)
	}
	if _, ok := d.Attributes[AttrRole]; ok {
		t.Error("a role was also exposed as a single value")
	}
}

func TestServices(t *testing.T) {
	f := newFixture(t)
	offer := func(minute int, mac, instance string, properties map[string]string) Observation {
		o := seen(minute, mac)
		o.Source = "mdns"
		o.Services = []Service{{Type: "_ipp._tcp", Instance: instance, Properties: properties}}
		return o
	}
	f.apply(offer(1, macA, "Laser", map[string]string{"ty": "old"}))
	f.apply(offer(5, macA, "Laser", map[string]string{"ty": "new"}))
	f.apply(offer(6, macA, "Laser", nil))                            // announced without details
	f.apply(offer(2, macA, "Laser", map[string]string{"ty": "old"})) // late
	f.apply(offer(3, macA, "Color", nil))
	services := f.want(1)[0].Services
	if len(services) != 2 || services[0].Instance != "Color" || services[1].Properties["ty"] != "new" ||
		services[1].Source != "mdns" || !services[1].FirstSeen.Equal(at(1)) || !services[1].LastSeen.Equal(at(6)) {
		t.Fatalf("services = %+v", services)
	}

	// Services follow a merge.
	f.apply(offer(7, macB, "Color", map[string]string{"ty": "color"}))
	f.apply(seen(8, macA).id("serial", "S1"))
	f.apply(seen(9, macB).id("serial", "S1"))
	services = f.want(1)[0].Services
	if len(services) != 2 || services[0].Properties["ty"] != "color" || !services[0].FirstSeen.Equal(at(3)) {
		t.Errorf("services after merge = %+v", services)
	}
}

func TestDocumentarySourceIsNotPresence(t *testing.T) {
	f := newFixture(t)
	o := Observation{Source: "ldap", Kind: Documentary, ObservedAt: at(1)}.id("ad_object_guid", "X")
	if r := f.apply(o); !r.Created {
		t.Error("device not created")
	}
	d := f.want(1)[0]
	if d.FirstSeen != nil || d.LastSeen != nil || d.DocumentedAt == nil || !d.DocumentedAt.Equal(at(1)) {
		t.Errorf("documentary source changed presence: %+v", d)
	}
}

func TestApplyRejects(t *testing.T) {
	f := newFixture(t)
	noTime := seen(1, macA)
	noTime.ObservedAt = time.Time{}
	documentedIP := seen(1, macA, "192.168.1.1")
	documentedIP.Kind = Documentary
	noSource := seen(1, macA)
	noSource.Source = ""
	service := func(kind, instance, key, value string) Observation {
		o := seen(1, macA)
		o.Services = []Service{{Type: kind, Instance: instance, Properties: map[string]string{key: value}}}
		return o
	}
	for name, o := range map[string]Observation{
		"service type":       service("ipp", "Laser", "ty", "x"),
		"service instance":   service("_ipp._tcp", "a\nb", "ty", "x"),
		"service key":        service("_ipp._tcp", "Laser", "a b", "x"),
		"service property":   service("_ipp._tcp", "Laser", "ty", "\x00"),
		"invented type":      seen(1, macA).attr("ldap", AttrType, "toaster", High),
		"reported unknown":   seen(1, macA).attr("ldap", AttrType, TypeUnknown, High),
		"ip only":            seen(1, "", "192.168.1.1"),
		"name only":          seen(1, "").attr("mdns", AttrName, "pc", High),
		"malformed mac":      seen(1, "zz"),
		"eui-64":             seen(1, "00:11:22:33:44:55:66:77"),
		"broadcast mac":      seen(1, "ff:ff:ff:ff:ff:ff"),
		"multicast mac":      seen(1, "01:00:5e:00:00:01"),
		"zero mac":           seen(1, "00:00:00:00:00:00"),
		"unspecified ip":     seen(1, macA, "0.0.0.0"),
		"multicast ip":       seen(1, macA, "224.0.0.251"),
		"broadcast ip":       seen(1, macA, "255.255.255.255"),
		"loopback ip":        seen(1, macA, "::1"),
		"ip without segment": seen(1, macA, "192.168.1.1").on(""),
		"no time":            noTime,
		"no source":          noSource,
		"documented ip":      documentedIP,
		"empty identifier":   seen(1, macA).id("serial", " "),
		"repeated kind":      seen(1, macA).id("serial", "1").id("serial", "2"),
		"unknown attribute":  seen(1, macA).attr("mdns", "color", "red", High),
		"empty value":        seen(1, macA).attr("mdns", AttrName, "", High),
		"control character":  seen(1, macA).attr("mdns", AttrName, "a\x1b[2J", High),
		"invalid utf-8":      seen(1, macA).attr("mdns", AttrName, "\xff", High),
		"oversized value":    seen(1, macA).attr("mdns", AttrName, strings.Repeat("a", 256), High),
		"no confidence":      seen(1, macA).attr("mdns", AttrName, "pc", 0),
	} {
		err := f.s.Update(t.Context(), func(tx *sql.Tx) error {
			_, err := Apply(t.Context(), tx, o)
			return err
		})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f.want(0)
}

func TestInventorySurvivesRestart(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA, "192.168.1.10").attr("ldap", AttrOS, "Windows 11", High))
	f.apply(seen(2, macA).attr("dhcp", AttrOS, "Linux", Low))
	f.apply(seen(3, macB, "192.168.1.10", "fe80::1").id("serial", "S1"))
	f.apply(seen(4, private, "192.168.1.11"))
	f.apply(seen(5, macC).id("serial", "S1"))
	before, err := json.Marshal(f.devices())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.open()
	after, _ := json.Marshal(f.want(3))
	if string(before) != string(after) {
		t.Errorf("inventory changed after restart:\n%s\n%s", before, after)
	}
	if r := f.apply(seen(6, macA)); r.Created {
		t.Error("known device reported as new after restart")
	}
}
