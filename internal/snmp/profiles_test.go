package snmp

import (
	"encoding/json"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/inventory"
)

func (a *agent) printer() {
	a.set(oidPrinterPages+".7.1", gosnmp.Counter32, uint32(12345))
	a.set(oidPrinterStatus+"7", gosnmp.Integer, 3)
	a.set(oidPrinterErrors+"7", gosnmp.OctetString, "\x21\x02")
	a.set(oidHostDevice+"7", gosnmp.OctetString, "Synthetic Laser 400")
	a.set(oidPrinterSerial+"7", gosnmp.OctetString, "PRN0001")
	for i, s := range []struct {
		class, most, level int
		name               string
	}{{3, 200, 50, "Black"}, {4, 100, 100, "Waste"}, {3, -2, 10, "Drum"}, {3, 100, -3, "Cyan"}, {1, 100, 101, "Other"}, {3, 100, 0, "Empty"}, {3, 0, 0, "Unmeasured"}} {
		row := ".7." + string(rune('1'+i))
		a.set(oidPrinterSupplies+"4"+row, gosnmp.Integer, s.class)
		a.set(oidPrinterSupplies+"6"+row, gosnmp.OctetString, s.name)
		a.set(oidPrinterSupplies+"8"+row, gosnmp.Integer, s.most)
		a.set(oidPrinterSupplies+"9"+row, gosnmp.Integer, s.level)
	}
	a.set(oidPrinterSupplies+"9.7.9", gosnmp.Integer, 5) // without a description
	a.set(oidPrinterSupplies+"6.8.1", gosnmp.OctetString, "of another device")
}

func text(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestPrinter(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(1)
	a.remove(oidEntity)
	a.printer()
	target := a.target("3")
	r, f := fetch(t, target)
	want := `{"status":"idle","errors":["low_toner","service_requested","maintenance_overdue"],"pages_total":12345,"supplies":[` +
		`{"name":"Black","kind":"consumed","percent":25},{"name":"Waste","kind":"receptacle","percent":100},{"name":"Drum","kind":"consumed"},` +
		`{"name":"Cyan","kind":"consumed"},{"name":"Other","kind":"other"},{"name":"Empty","kind":"consumed","percent":0},{"name":"Unmeasured","kind":"consumed"}]}`
	if f.text != "" || text(r.printer) != want || r.profile != inventory.ProfilePrinter || r.ups != nil {
		t.Errorf("%+v\n got %s\nwant %s", f, text(r.printer), want)
	}
	if r.product != (chassis{model: "Synthetic Laser 400", serial: "PRN0001"}) {
		t.Errorf("product %+v", r.product)
	}
	a.onlyReads()

	// A server lists the queues it shares among its devices.
	a.remove(oidPrinterPages)
	if r, f = fetch(t, target); f.text != "" || r.printer != nil || r.profile != "" {
		t.Errorf("print server: %+v, %+v", f, r)
	}
}

func TestUPS(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(1)
	a.remove(oidEntity)
	for suffix, value := range map[string]any{"1.1.0": "Synthetic", "1.2.0": "UPS 1500", "2.1.0": 2, "2.2.0": 42, "2.3.0": 17, "2.4.0": 80, "4.1.0": 5, "4.4.1.5.1": 35, "6.1.0": uint32(1)} {
		kind := gosnmp.Integer
		switch value.(type) {
		case string:
			kind = gosnmp.OctetString
		case uint32:
			kind = gosnmp.Gauge32
		}
		a.set(oidUPS+suffix, kind, value)
	}
	target := a.target("3")
	r, f := fetch(t, target)
	if want := `{"output":"battery","battery":"normal","charge_percent":80,"load_percent":35,"remaining_min":17,"on_battery_s":42,"alarms":1}`; f.text != "" || text(r.ups) != want ||
		r.profile != inventory.ProfileUPS || r.product != (chassis{vendor: "Synthetic", model: "UPS 1500"}) || r.printer != nil {
		t.Errorf("%+v, %s, %+v", f, text(r.ups), r.product)
	}
	for _, suffix := range []string{"2.4.0", "2.3.0", "4.4.1.5.1", "6.1.0", "2.2.0"} {
		a.remove(oidUPS + suffix)
	}
	a.set(oidUPS+"2.1.0", gosnmp.Integer, 99)
	if r, _ = fetch(t, target); text(r.ups) != `{"output":"battery","battery":"unknown"}` {
		t.Errorf("without details: %s", text(r.ups))
	}
	a.set(oidUPS+"2.1.0", gosnmp.Integer, 0)
	if r, _ = fetch(t, target); text(r.ups) != `{"output":"battery","battery":"unknown"}` {
		t.Errorf("out of range: %s", text(r.ups))
	}
	a.remove(oidUPS + "4.1.0")
	if r, _ = fetch(t, target); r.ups != nil || r.profile != "" {
		t.Errorf("not a UPS: %s", text(r.ups))
	}
	a.onlyReads()
}
