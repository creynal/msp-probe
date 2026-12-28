package decode

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

const mdnsPort = 5353

var (
	mdnsGroup4 = netip.MustParseAddr("224.0.0.251")
	mdnsGroup6 = netip.MustParseAddr("ff02::fb")
)

// deviceInfo describes the host itself and has no SRV record.
const deviceInfo = "_device-info._tcp"

// serviceProperties lists the TXT keys kept as classification evidence.
// URLs, serial numbers and free notes are deliberately left out.
var serviceProperties = map[string]bool{
	"ty": true, "usb_mfg": true, "usb_mdl": true, "rp": true, // printers
	"model": true, "md": true, "ci": true, // other devices; "ci" is a HomeKit category
	"am": true, "rpmd": true, // Apple models
}

// mdns attributes records to the sender only when the message ties them to
// the source address: a gateway may repeat the records of other hosts.
func (p packet) mdns(src netip.Addr, b []byte) ([]inventory.Observation, error) {
	if len(b) < dnsHeaderSize {
		return nil, errDNS
	}
	o := p.presence("mdns", p.source)
	o.IPs = []netip.Addr{src}
	// Only a successful response asserts something about its sender.
	if b[2]&0x80 == 0 || b[2]&0x78 != 0 || b[3]&0x0f != 0 {
		return []inventory.Observation{o}, nil
	}
	records, err := parseDNSRecords(b)
	if err != nil {
		return nil, err
	}

	own := make(map[string]string) // host key to label
	for _, r := range records {
		if r.address.IsValid() && r.address == src && len(r.name) == 2 && strings.EqualFold(r.name[1], "local") {
			own[r.name.key()] = r.name[0]
		}
	}
	if len(own) == 1 {
		for _, label := range own {
			if inventory.ValidText(label) {
				o.Attributes = []inventory.Attribute{{Name: inventory.AttrName, Value: label, Confidence: inventory.Medium, Rule: "mdns-host"}}
			}
		}
	}

	alone := len(own) > 0 // no other host in the message
	services := make(map[string]inventory.Service)
	add := func(name dnsName) {
		if s, ok := service(name); ok {
			services[name.key()] = s
		}
	}
	for _, r := range records {
		host := r.name
		if r.kind == dnsTypeSRV {
			host = r.target
		} else if r.kind == dnsTypeTXT {
			continue
		}
		if _, ok := own[host.key()]; !ok {
			alone = false
		} else if r.kind == dnsTypeSRV {
			add(r.name)
		}
	}
	for _, r := range records {
		if r.kind != dnsTypeTXT {
			continue
		}
		if s, ok := service(r.name); ok && s.Type == deviceInfo && alone {
			add(r.name)
		}
		if s, ok := services[r.name.key()]; ok {
			s.Properties = properties(r.text)
			services[r.name.key()] = s
		}
	}
	for _, s := range services {
		o.Services = append(o.Services, s)
	}
	slices.SortFunc(o.Services, func(a, b inventory.Service) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Instance, b.Instance))
	})
	return []inventory.Observation{o}, nil
}

// service splits "<instance>.<service>.<protocol>.local".
func service(name dnsName) (inventory.Service, bool) {
	if len(name) != 4 || !strings.EqualFold(name[3], "local") {
		return inventory.Service{}, false
	}
	s := inventory.Service{Type: strings.ToLower(name[1] + "." + name[2]), Instance: name[0]}
	return s, s.Validate() == nil
}

func properties(text []string) map[string]string {
	var kept map[string]string
	for _, pair := range text {
		key, value, _ := strings.Cut(pair, "=")
		key = strings.ToLower(key)
		if _, seen := kept[key]; seen || !serviceProperties[key] || !inventory.ValidText(value) {
			continue
		}
		if kept == nil {
			kept = make(map[string]string)
		}
		kept[key] = value
	}
	return kept
}
