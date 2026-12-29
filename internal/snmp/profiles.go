package snmp

import (
	"strconv"

	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

const (
	oidPrinterPages    = ".1.3.6.1.2.1.43.10.2.1.4"
	oidPrinterSerial   = ".1.3.6.1.2.1.43.5.1.1.17."
	oidPrinterSupplies = ".1.3.6.1.2.1.43.11.1.1."
	oidHostDevice      = ".1.3.6.1.2.1.25.3.2.1.3."
	oidPrinterStatus   = ".1.3.6.1.2.1.25.3.5.1.1."
	oidPrinterErrors   = ".1.3.6.1.2.1.25.3.5.1.2."
	oidUPS             = ".1.3.6.1.2.1.33.1."

	maxSupplies = 32
)

var (
	printerStatuses = []string{"", "other", "unknown", "idle", "printing", "warmup"}
	printerErrors   = []string{"low_paper", "no_paper", "low_toner", "no_toner", "door_open", "jammed", "offline", "service_requested",
		"input_tray_missing", "output_tray_missing", "marker_supply_missing", "output_near_full", "output_full", "input_tray_empty", "maintenance_overdue"}
	batteryStates = []string{"", "unknown", "normal", "low", "depleted"}
	outputSources = []string{"", "other", "none", "mains", "bypass", "battery", "booster", "reducer"}
)

// pick translates an enumeration, whose first value is 1.
func pick(names []string, v gosnmp.SnmpPDU) string {
	if n, ok := number(v); ok && n > 0 && n < uint64(len(names)) {
		return names[n]
	}
	return "unknown"
}

func percent(v gosnmp.SnmpPDU) *int {
	if n, ok := number(v); ok && n <= 1000 {
		return new(int(n))
	}
	return nil
}

func signed(v gosnmp.SnmpPDU) (int64, bool) {
	n, ok := v.Value.(int)
	return int64(n), ok && v.Type == gosnmp.Integer
}

// printer recognizes a printer by its page counter. Being listed among the
// devices of a host is not enough: a server lists the queues it shares.
func (s *session) printer(r *reading) error {
	device := 0
	p := &measure.Printer{Errors: []string{}, Supplies: []measure.Supply{}}
	if err := s.walk(oidPrinterPages, func(index []int, v gosnmp.SnmpPDU) bool {
		if n, ok := number(v); ok && len(index) == 2 {
			device, p.Pages = index[0], &n
		}
		return false
	}); err != nil || device == 0 {
		return err
	}
	at := "." + strconv.Itoa(device)
	status, errors, model, serial := oidPrinterStatus+at[1:], oidPrinterErrors+at[1:], oidHostDevice+at[1:], oidPrinterSerial+at[1:]
	values, err := s.get(status, errors, model, serial)
	if err != nil {
		return err
	}
	p.Status = pick(printerStatuses, values[status])
	bits := octets(values[errors])
	for i, name := range printerErrors {
		if i/8 < len(bits) && bits[i/8]>>(7-i%8)&1 != 0 {
			p.Errors = append(p.Errors, name)
		}
	}
	r.printer, r.profile = p, inventory.ProfilePrinter
	r.product = chassis{model: clean(octets(values[model])), serial: clean(octets(values[serial]))}

	type supply struct {
		measure.Supply
		level, most int64
		known       bool
	}
	rows := make(map[int]*supply)
	var order []int
	for _, column := range []int{6, 4, 8, 9} {
		if err := s.walk(oidPrinterSupplies+strconv.Itoa(column)+at, func(index []int, v gosnmp.SnmpPDU) bool {
			if len(index) != 1 {
				return true
			}
			x := rows[index[0]]
			if x == nil {
				if len(rows) == maxSupplies || column != 6 {
					return column != 6
				}
				x = &supply{Supply: measure.Supply{Name: clean(octets(v)), Kind: "other"}}
				rows[index[0]], order = x, append(order, index[0])
			}
			n, ok := signed(v)
			switch column {
			case 4:
				x.Kind = map[int64]string{3: "consumed", 4: "receptacle"}[n]
				if x.Kind == "" {
					x.Kind = "other"
				}
			case 8:
				x.most = n
			case 9:
				x.level, x.known = n, ok
			}
			return true
		}); err != nil {
			return err
		}
	}
	for _, i := range order {
		x := rows[i]
		// Negative values mean unknown, or some left without saying how much.
		if x.known && x.level >= 0 && x.most > 0 && x.level <= x.most {
			x.Percent = new(int(float64(x.level) / float64(x.most) * 100))
		}
		p.Supplies = append(p.Supplies, x.Supply)
	}
	return nil
}

func (s *session) ups(r *reading) error {
	const vendor, model, battery, onBattery, minutes, charge, source, load, alarms = oidUPS + "1.1.0", oidUPS + "1.2.0", oidUPS + "2.1.0",
		oidUPS + "2.2.0", oidUPS + "2.3.0", oidUPS + "2.4.0", oidUPS + "4.1.0", oidUPS + "4.4.1.5.1", oidUPS + "6.1.0"
	v, err := s.get(vendor, model, battery, onBattery, minutes, charge, source, load, alarms)
	if err != nil {
		return err
	}
	// The state of the battery and the source of the output are what makes a UPS.
	if _, ok := v[battery]; !ok {
		return nil
	}
	if _, ok := v[source]; !ok {
		return nil
	}
	count := func(oid string) *int64 {
		if n, ok := number(v[oid]); ok && n < 1<<31 {
			return new(int64(n))
		}
		return nil
	}
	r.profile = inventory.ProfileUPS
	r.product = chassis{vendor: clean(octets(v[vendor])), model: clean(octets(v[model]))}
	r.ups = &measure.UPS{Output: pick(outputSources, v[source]), Battery: pick(batteryStates, v[battery]), Charge: percent(v[charge]),
		Load: percent(v[load]), Remaining: count(minutes), OnBattery: count(onBattery), Alarms: count(alarms)}
	return nil
}
