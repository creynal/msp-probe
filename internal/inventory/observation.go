// Package inventory reconciles normalized observations into devices.
package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kind tells whether an observation proves presence on the LAN.
type Kind int

const (
	Presence    Kind = iota + 1 // the device itself was seen on the LAN
	Documentary                 // a directory or a table mentions the device
)

// Confidence ranks the reliability of an attribute.
type Confidence int

const (
	Low Confidence = iota + 1
	Medium
	High
)

// MarshalText implements encoding.TextMarshaler.
func (c Confidence) MarshalText() ([]byte, error) {
	switch c {
	case Low:
		return []byte("low"), nil
	case Medium:
		return []byte("medium"), nil
	case High:
		return []byte("high"), nil
	}
	return nil, fmt.Errorf("niveau de confiance inconnu %d", int(c))
}

// Attribute names. Type, role, vendor, model and OS stay separate.
const (
	AttrName      = "name"
	AttrType      = "type"
	AttrRole      = "role"
	AttrVendor    = "vendor"
	AttrModel     = "model"
	AttrOS        = "os"
	AttrOSVersion = "os_version"
	AttrSerial    = "serial_number"

	// Raw evidence kept for the classification rules.
	AttrDHCPVendorClass = "dhcp_vendor_class"
	AttrDHCPParameters  = "dhcp_parameters"
	// AttrDHCPLease is an address granted by a server. It proves neither
	// that the device uses the address nor that it is still present.
	AttrDHCPLease = "dhcp_lease"
	// AttrNetBIOSServer is the bit field announced to the computer browser.
	AttrNetBIOSServer    = "netbios_server_type"
	AttrLLDPCapabilities = "lldp_capabilities" // enabled ones
	AttrLLDPDescription  = "lldp_description"
	// AttrManagementIP is declared by the device. It does not prove that it
	// is used on the segment.
	AttrManagementIP = "management_address"
	// What a managed device says of itself through SNMP.
	AttrSNMPDescription = "snmp_description"
	AttrSNMPObject      = "snmp_object_id" // names the product, by manufacturer
	AttrSNMPServices    = "snmp_services"  // bit field of the layers
	AttrSNMPProfile     = "snmp_profile"   // family of objects that it offers
	// What the tables of a switch or of a router say of a device.
	AttrNeighborIPs = "neighbor_addresses"
	AttrSwitchPort  = "switch_port" // configured name of the switch, then port
	AttrVLAN        = "vlan"
)

var knownAttributes = map[string]bool{
	AttrName: true, AttrType: true, AttrRole: true, AttrVendor: true,
	AttrModel: true, AttrOS: true, AttrOSVersion: true, AttrSerial: true,
	AttrSNMPDescription: true, AttrSNMPObject: true, AttrSNMPServices: true, AttrSNMPProfile: true,
	AttrNeighborIPs: true, AttrSwitchPort: true, AttrVLAN: true,
	AttrDHCPVendorClass: true, AttrDHCPParameters: true, AttrDHCPLease: true,
	AttrNetBIOSServer: true, AttrLLDPCapabilities: true, AttrLLDPDescription: true, AttrManagementIP: true,
}

const maxValueBytes = 255

// Observation is what one source reported about one device at one time.
// It needs a MAC address or a strong identifier: an IP address or a name
// does not identify a device.
type Observation struct {
	Source      string
	Kind        Kind
	ObservedAt  time.Time
	Segment     string // where MAC and IP addresses are meaningful, e.g. "eth0"
	MAC         string
	IPs         []netip.Addr // current addresses, presence only
	ExternalIDs []ExternalID
	Attributes  []Attribute
	Services    []Service
}

// IDDirectory is the kind of the identifier given by Active Directory.
const IDDirectory = "ad_object_guid"

// ExternalID is a strong identifier: unique to a device and stable.
type ExternalID struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Service is what a device announces, e.g. through DNS-SD. It says what the
// device offers, not what it is: a server may share a printer.
type Service struct {
	Type       string            `json:"type"` // e.g. "_ipp._tcp" or "upnp:Printer"
	Instance   string            `json:"instance"`
	Properties map[string]string `json:"properties"`
}

// UPnPPrefix marks a UPnP device type among the services.
const UPnPPrefix = "upnp:"

// Validate reports why Apply would reject the service, if it would.
func (s Service) Validate() error {
	if !serviceType.MatchString(s.Type) {
		return errors.New("type de service invalide")
	}
	if err := checkText("instance de service", s.Instance); err != nil {
		return err
	}
	for key, value := range s.Properties {
		if !propertyKey.MatchString(key) {
			return errors.New("propriété de service invalide")
		}
		if err := checkText("propriété "+key, value); err != nil {
			return err
		}
	}
	return nil
}

var (
	serviceType = regexp.MustCompile(`^(_[a-z0-9_-]{1,62}\._(tcp|udp)|` + UPnPPrefix + `[A-Za-z0-9_-]{1,64})$`)
	propertyKey = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// Attribute is one reported property and the rule that produced it.
type Attribute struct {
	Name       string
	Value      string
	Confidence Confidence
	Rule       string
}

// Validate reports why Apply would reject the observation, if it would.
func (o Observation) Validate() error {
	_, err := o.normalize()
	return err
}

// normalize validates untrusted input and returns its canonical form.
func (o Observation) normalize() (Observation, error) {
	if o.Kind != Presence && o.Kind != Documentary {
		return o, errors.New("nature d'observation inconnue")
	}
	if o.ObservedAt.IsZero() {
		return o, errors.New("observation sans date")
	}
	if err := checkText("source", o.Source); err != nil {
		return o, err
	}
	if o.MAC == "" && len(o.ExternalIDs) == 0 {
		return o, errors.New("observation sans adresse MAC ni identifiant fort")
	}
	if o.MAC != "" {
		mac, err := parseMAC(o.MAC)
		if err != nil {
			return o, err
		}
		o.MAC = mac.String()
		if isPrivate(mac) && o.Segment == "" {
			return o, errors.New("adresse MAC privée sans segment")
		}
	}

	ips := make([]netip.Addr, 0, len(o.IPs))
	for _, ip := range o.IPs {
		ip = ip.Unmap().WithZone("")
		if !AssignableIP(ip) {
			return o, fmt.Errorf("adresse IP non attribuable %s", ip)
		}
		ips = append(ips, ip)
	}
	if len(ips) > 0 && (o.Segment == "" || o.Kind != Presence) {
		return o, errors.New("adresse IP sans segment ou sans preuve de présence")
	}
	o.IPs = ips

	kinds := make(map[string]bool)
	for _, id := range o.ExternalIDs {
		if err := errors.Join(checkText("type d'identifiant", id.Kind), checkText("identifiant", id.Value)); err != nil {
			return o, err
		}
		if kinds[id.Kind] {
			return o, fmt.Errorf("plusieurs identifiants de type %q", id.Kind)
		}
		kinds[id.Kind] = true
	}
	for _, a := range o.Attributes {
		if !knownAttributes[a.Name] {
			return o, fmt.Errorf("attribut inconnu %q", a.Name)
		}
		if err := errors.Join(checkText(a.Name, a.Value), checkText("règle", a.Rule)); err != nil {
			return o, err
		}
		if a.Confidence < Low || a.Confidence > High {
			return o, fmt.Errorf("attribut %s sans niveau de confiance", a.Name)
		}
		if a.Name == AttrType && !knownTypes[a.Value] {
			return o, fmt.Errorf("type d'appareil inconnu %q", a.Value)
		}
	}
	for _, s := range o.Services {
		if err := s.Validate(); err != nil {
			return o, err
		}
	}
	return o, nil
}

// AssignableIP reports whether one device can own the address.
func AssignableIP(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// ValidText reports whether an untrusted value can be stored and displayed.
func ValidText(value string) bool {
	return strings.TrimSpace(value) != "" && len(value) <= maxValueBytes && utf8.ValidString(value) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func checkText(what, value string) error {
	if !ValidText(value) {
		return fmt.Errorf("%s : texte vide, trop long ou invalide", what)
	}
	return nil
}

func parseMAC(text string) (net.HardwareAddr, error) {
	mac, err := net.ParseMAC(text)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
		return nil, fmt.Errorf("adresse MAC invalide %q", text)
	}
	return mac, nil
}

// isPrivate reports a locally administered address, often random.
func isPrivate(mac net.HardwareAddr) bool { return mac[0]&2 != 0 }
