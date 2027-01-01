package inventory

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RulesVersion changes with every change to the classification rules.
// Deductions are computed on reading, so new rules apply to known devices.
const RulesVersion = 10

// Device types. A workstation is a desktop or a laptop.
const (
	TypeUnknown     = "unknown"
	TypeWorkstation = "workstation"
	TypeServer      = "server"
	TypeHypervisor  = "hypervisor"
	TypeSwitch      = "switch"
	TypeRouter      = "router"
	TypeFirewall    = "firewall"
	TypeAccessPoint = "access_point"
	TypePrinter     = "printer" // multifunction included
	TypeStorage     = "storage"
	TypeIPPhone     = "ip_phone"
	TypePBX         = "pbx"
	TypeSmartphone  = "smartphone"
	TypeTablet      = "tablet"
	TypeCamera      = "camera" // recorder included
	TypePower       = "power"  // UPS and PDU
	TypeIoT         = "iot"
)

// knownTypes are the values a source may report: it stays silent rather
// than reporting an unknown type.
var knownTypes = map[string]bool{
	TypeWorkstation: true, TypeServer: true, TypeHypervisor: true, TypeSwitch: true, TypeRouter: true,
	TypeFirewall: true, TypeAccessPoint: true, TypePrinter: true, TypeStorage: true, TypeIPPhone: true,
	TypePBX: true, TypeSmartphone: true, TypeTablet: true, TypeCamera: true, TypePower: true, TypeIoT: true,
}

const (
	rolePrintServer      = "print_server"
	roleDHCPServer       = "dhcp_server"
	roleIPv6Router       = "ipv6_router"
	RoleDomainController = "domain_controller"
)

// deductions gathers what the rules conclude, by attribute.
type deductions map[string][]Evidence

// add records a conclusion dated and sourced like the fact it rests on.
func (d deductions) add(fact Evidence, attribute, value string, c Confidence, rule string) {
	if value == "" {
		return
	}
	d[attribute] = append(d[attribute], Evidence{
		Value: value, Source: fact.Source, Confidence: c, Rule: rule,
		ObservedAt: fact.ObservedAt, first: fact.first, deduced: true,
	})
}

// deduce applies the rules to raw facts. A rule that cannot tell between
// several types stays silent: a wrong type is worse than an unknown one.
func deduce(attributes map[string]Value, roles []Evidence, services []SeenService, interfaces []Interface) deductions {
	d := make(deductions)
	d.fromVendorClass(attributes[AttrDHCPVendorClass].Evidence, attributes[AttrDHCPParameters].Value)
	d.fromParameters(attributes[AttrDHCPParameters].Evidence)
	d.fromBrowser(attributes[AttrNetBIOSServer].Evidence)
	d.fromLLDP(attributes[AttrLLDPCapabilities].Evidence, attributes[AttrLLDPDescription].Value)
	d.fromDirectory(attributes[AttrOS].Evidence, roles)
	switch e := attributes[AttrSNMPProfile].Evidence; e.Value {
	case ProfilePrinter:
		d.add(e, AttrType, TypePrinter, High, "snmp-printer")
	case ProfileUPS:
		d.add(e, AttrType, TypePower, High, "snmp-ups")
	}
	d.fromSNMP(attributes[AttrSNMPObject].Evidence, attributes[AttrSNMPServices].Value)
	d.fromAnswers(attributes)
	d.fromRoles(roles)
	d.fromPrinting(services)
	d.fromHome(services)
	d.fromSonos(services)
	d.fromOmada(attributes[AttrDHCPVendorClass].Evidence)
	d.fromOmada(attributes[AttrLLDPDescription].Evidence)
	name := attributes[AttrName]
	for _, e := range append([]Evidence{name.Evidence}, name.Conflicts...) {
		d.fromName(e, attributes, services, interfaces)
	}
	for _, s := range services {
		d.fromService(s)
	}
	return d
}

var (
	androidClass = regexp.MustCompile(`^android-dhcp-(\d{1,2}(?:\.\d{1,2}){0,2})$`)
	appleModel   = regexp.MustCompile(`^([A-Za-z]+)\d{1,3},\d{1,3}$`)
)

// windowsOptions tells whether a list of requested options may come from
// Windows, which always asks for the NetBIOS ones. An unknown list may.
func windowsOptions(list string) bool {
	options := strings.Split(list, ",")
	return list == "" || slices.Contains(options, "44") && slices.Contains(options, "46") && slices.Contains(options, "47")
}

func (d deductions) fromVendorClass(e Evidence, options string) {
	class := e.Value
	if class == "MSFT 5.0" {
		// Every Windows version sends it, servers included. So do some
		// routers, which request other options.
		if windowsOptions(options) {
			d.add(e, AttrOS, "Windows", Medium, "dhcp-class-windows")
		}
	} else if m := androidClass.FindStringSubmatch(class); m != nil {
		// Phones, tablets, televisions and terminals all run Android.
		d.add(e, AttrOS, "Android", Medium, "dhcp-class-android")
		d.add(e, AttrOSVersion, m[1], Medium, "dhcp-class-android")
	} else if model, ok := strings.CutPrefix(class, "Cisco Systems, Inc. IP Phone"); ok {
		d.add(e, AttrType, TypeIPPhone, Medium, "dhcp-class-cisco-phone")
		d.add(e, AttrVendor, "Cisco", Medium, "dhcp-class-cisco-phone")
		d.add(e, AttrModel, strings.TrimSpace(model), Medium, "dhcp-class-cisco-phone")
	}
}

// appleOptions matches the ordered list requested by Apple systems. Phones,
// tablets, televisions and speakers share the short one; only Macs add the
// directory and NetBIOS options.
var appleOptions = regexp.MustCompile(`^1,121,3,6,15(?:,108)?(?:,114)?,119(?:,162)?,252(,95,44,46)?$`)

func (d deductions) fromParameters(e Evidence) {
	m := appleOptions.FindStringSubmatch(e.Value)
	if m == nil {
		return
	}
	d.add(e, AttrVendor, "Apple", Low, "dhcp-options-apple")
	if m[1] != "" {
		d.add(e, AttrType, TypeWorkstation, Low, "dhcp-options-mac")
		d.add(e, AttrOS, "macOS", Low, "dhcp-options-mac")
	}
}

// Server types announced to the computer browser.
const (
	browserDomainController = 0x8 | 0x10
	browserUnix             = 0x800 // Samba: NAS, printers and servers
	browserNT               = 0x1000
	browserNTServer         = 0x8000
)

func (d deductions) fromBrowser(e Evidence) {
	bits, err := strconv.ParseUint(e.Value, 0, 32)
	if err != nil || bits&browserUnix != 0 || bits&browserNT == 0 {
		return
	}
	d.add(e, AttrOS, "Windows", Medium, "netbios-windows")
	switch {
	case bits&browserDomainController != 0:
		d.add(e, AttrType, TypeServer, Medium, "netbios-domain-controller")
		d.add(e, AttrRole, RoleDomainController, Medium, "netbios-domain-controller")
	case bits&browserNTServer != 0:
		d.add(e, AttrType, TypeServer, Medium, "netbios-windows-server")
	default:
		// Some printers and storage units imitate a workstation.
		d.add(e, AttrType, TypeWorkstation, Low, "netbios-windows-workstation")
	}
}

// SourceDirectory reports what a computer wrote in its own account.
const SourceDirectory = "ldap"

var windowsClient = regexp.MustCompile(`^Windows (XP|Vista|7|8|8\.1|10|11)( |$)`)

func (d deductions) fromDirectory(e Evidence, roles []Evidence) {
	for _, r := range roles {
		if r.Source == SourceDirectory && r.Value == RoleDomainController {
			d.add(r, AttrType, TypeServer, High, "ldap-domain-controller")
		}
	}
	if e.Source != SourceDirectory {
		return
	}
	switch {
	case strings.HasPrefix(e.Value, "Windows Server "):
		d.add(e, AttrType, TypeServer, High, "ldap-windows-server")
	case windowsClient.MatchString(e.Value) && !strings.Contains(e.Value, "multi-session"):
		d.add(e, AttrType, TypeWorkstation, High, "ldap-windows-workstation")
	}
}

// fromLLDP uses the enabled capabilities. A Linux host running virtual
// machines or containers is a bridge and a router too.
func (d deductions) fromLLDP(e Evidence, description string) {
	if e.Value == "" {
		return
	}
	enabled := strings.Split(e.Value, ",")
	has := func(name string) bool { return slices.Contains(enabled, name) }
	switch {
	case has("telephone"): // often a bridge for the computer behind it
		d.add(e, AttrType, TypeIPPhone, Medium, "lldp-telephone")
	case has("wlan") && !has("router") && !has("station"):
		d.add(e, AttrType, TypeAccessPoint, Medium, "lldp-wlan")
	case has("station") || has("wlan") || strings.Contains(description, "Linux"):
	case has("bridge") && has("router"): // a switch between VLANs or a firewall
	case has("bridge"):
		d.add(e, AttrType, TypeSwitch, Low, "lldp-bridge")
	case has("router"):
		d.add(e, AttrType, TypeRouter, Low, "lldp-router")
	}
}

// SourceSNMP reports what a managed device says of itself.
const SourceSNMP = "snmp"

// SourceSNMPTables reports what a managed device knows of the others.
const SourceSNMPTables = "snmp_tables"

// SourceDHCPWindows reports the leases exported by a Windows DHCP server.
const SourceDHCPWindows = "dhcp_windows"

// Values of AttrSNMPProfile.
const (
	ProfilePrinter = "printer"
	ProfileUPS     = "ups"
)

// enterprises are numbers assigned by IANA to manufacturers. Those of the
// makers of generic agents, such as Net-SNMP, say nothing of the device.
var enterprises = map[string]string{
	"9": "Cisco", "11": "HP", "171": "D-Link", "253": "Xerox", "318": "APC", "367": "Ricoh", "534": "Eaton",
	"641": "Lexmark", "674": "Dell", "890": "Zyxel", "1248": "Epson", "1347": "Kyocera", "1602": "Canon",
	"1916": "Extreme Networks", "2011": "Huawei", "2435": "Brother", "2636": "Juniper", "4526": "Netgear",
	"6574": "Synology", "8741": "SonicWall", "11863": "TP-Link", "12356": "Fortinet", "14823": "Aruba",
	"14988": "MikroTik", "24681": "QNAP", "25506": "H3C", "41112": "Ubiquiti", "47196": "Aruba",
}

// products are the identifiers that name a kind of device by themselves.
var products = []struct{ prefix, kind, os, rule string }{
	{"1.3.6.1.4.1.311.1.1.3.1.1", TypeWorkstation, "Windows", "snmp-windows-workstation"},
	{"1.3.6.1.4.1.311.1.1.3.1.2", TypeServer, "Windows", "snmp-windows-server"},
	{"1.3.6.1.4.1.311.1.1.3.1.3", TypeServer, "Windows", "snmp-windows-domain-controller"},
	{"1.3.6.1.4.1.12356.101.1", TypeFirewall, "", "snmp-fortigate"},
	{"1.3.6.1.4.1.6876.4.1", TypeHypervisor, "VMware ESXi", "snmp-esxi"},
}

func (d deductions) fromSNMP(object Evidence, services string) {
	id, ok := strings.CutPrefix(object.Value, "1.3.6.1.4.1.")
	if !ok {
		return
	}
	number, _, _ := strings.Cut(id, ".")
	d.add(object, AttrVendor, enterprises[number], Medium, "snmp-enterprise")
	for _, p := range products {
		if object.Value == p.prefix || strings.HasPrefix(object.Value, p.prefix+".") {
			d.add(object, AttrType, p.kind, Medium, p.rule)
			d.add(object, AttrOS, p.os, Medium, p.rule)
			return
		}
	}
	// Only the link layer, repeaters included. A switch that also routes or
	// has applications cannot be told from a router or a host.
	if services == "2" || services == "3" {
		d.add(object, AttrType, TypeSwitch, Low, "snmp-link-layer")
	}
}

// upnpTypes leaves out what software on a computer also announces, such as
// media servers and renderers.
var upnpTypes = map[string]string{
	"InternetGatewayDevice": TypeRouter, "Printer": TypePrinter, "DigitalSecurityCamera": TypeCamera, "ZonePlayer": TypeIoT,
}

// systems are named by the SSH and HTTP servers that they distribute.
var systems = []struct{ mark, os string }{
	{"ubuntu", "Ubuntu"}, {"raspbian", "Raspbian"}, {"debian", "Debian"}, {"freebsd", "FreeBSD"},
	{"openssh_for_windows", "Windows"}, {"microsoft-iis/", "Windows"}, {"microsoft-httpapi/", "Windows"},
}

// webPages recognizes what a manufacturer writes in the home page of its
// devices, or in the name of their server.
var webPages = []struct {
	attribute    string
	text         *regexp.Regexp // its group, if any, is the model
	kind, vendor string
	rule         string
}{
	{AttrHTTPServer, regexp.MustCompile(`^HP HTTP Server; (HP [^;]+?)(?: - \w+)?(?:;|$)`), TypePrinter, "HP", "http-hp-printer"},
	{AttrHTTPServer, regexp.MustCompile(`^(?:DNVRS-Webs|App-webs/?)$`), TypeCamera, "Hikvision", "http-hikvision"},
	{AttrHTTPTitle, regexp.MustCompile(`^Reolink$`), TypeCamera, "Reolink", "http-reolink"},
	{AttrHTTPTitle, regexp.MustCompile(`^FRITZ!Box(?: [0-9]{4}\w*)?$`), TypeRouter, "AVM", "http-fritzbox"},
	{AttrHTTPTitle, regexp.MustCompile(`\bSynology (?:DiskStation|RackStation|NAS)\b`), TypeStorage, "Synology", "http-synology"},
	// The same system runs on routers, switches and access points.
	{AttrHTTPTitle, regexp.MustCompile(`^RouterOS\b`), "", "MikroTik", "http-mikrotik"},
}

// windowsBuilds are those of a single family. Others, such as 17763 or
// 26100, are shared by a client and a server.
var windowsBuilds = map[string]string{
	"10.0.19043": TypeWorkstation, "10.0.19044": TypeWorkstation, "10.0.19045": TypeWorkstation,
	"10.0.22000": TypeWorkstation, "10.0.22621": TypeWorkstation, "10.0.22631": TypeWorkstation, "10.0.26200": TypeWorkstation,
	"10.0.20348": TypeServer, "10.0.25398": TypeServer,
}

// fromAnswers uses what the services of the device said when asked.
func (d deductions) fromAnswers(attributes map[string]Value) {
	banner := attributes[AttrSSHBanner].Evidence
	for _, e := range []Evidence{banner, attributes[AttrHTTPServer].Evidence} {
		for _, s := range systems {
			if strings.Contains(strings.ToLower(e.Value), s.mark) {
				d.add(e, AttrOS, s.os, Medium, e.Source+"-system")
				break
			}
		}
	}
	switch {
	case strings.HasPrefix(banner.Value, "SSH-2.0-ROSSSH"):
		d.add(banner, AttrVendor, "MikroTik", Medium, "ssh-mikrotik")
	case strings.HasPrefix(banner.Value, "SSH-2.0-Cisco-"), strings.HasPrefix(banner.Value, "SSH-1.99-Cisco-"):
		d.add(banner, AttrVendor, "Cisco", Medium, "ssh-cisco")
	}
	for _, p := range webPages {
		e := attributes[p.attribute].Evidence
		m := p.text.FindStringSubmatch(e.Value)
		if m == nil {
			continue
		}
		d.add(e, AttrType, p.kind, Low, p.rule)
		d.add(e, AttrVendor, p.vendor, Low, p.rule)
		if len(m) > 1 {
			d.add(e, AttrModel, m[1], Low, p.rule)
		}
	}
	if e := attributes[AttrSMBBuild].Evidence; e.Value != "" {
		d.add(e, AttrOS, "Windows", Medium, "smb-build")
		d.add(e, AttrOSVersion, e.Value, Medium, "smb-build")
		d.add(e, AttrType, windowsBuilds[e.Value], Medium, "smb-build")
	}
	// Linux servers offer TLS too, and a few of them NLA.
	if e := attributes[AttrRDPSecurity].Evidence; e.Value == "nla" {
		d.add(e, AttrOS, "Windows", Low, "rdp-nla")
	}
}

func (d deductions) fromRoles(roles []Evidence) {
	latest := func(value string) (e Evidence, ok bool) {
		for _, r := range roles {
			if r.Value == value && (!ok || r.ObservedAt.After(e.ObservedAt)) {
				e, ok = r, true
			}
		}
		return e, ok
	}
	dhcp, isDHCP := latest(roleDHCPServer)
	router, isRouter := latest(roleIPv6Router)
	if !isDHCP || !isRouter {
		return // a DHCP server alone is often a Windows server
	}
	// The conclusion holds since both facts are known, and as long as both
	// are confirmed. A firewall behaves the same, hence the low confidence.
	fact := Evidence{Source: dhcp.Source + "+" + router.Source, ObservedAt: dhcp.ObservedAt, first: dhcp.first}
	if router.ObservedAt.Before(fact.ObservedAt) {
		fact.ObservedAt = router.ObservedAt
	}
	if router.first.After(fact.first) {
		fact.first = router.first
	}
	if fact.first.After(fact.ObservedAt) {
		fact.first = fact.ObservedAt
	}
	d.add(fact, AttrType, TypeRouter, Low, "gateway-roles")
}

// fromPrinting separates printers from hosts sharing one. CUPS publishes
// shared queues under "printers/" or "classes/".
func (d deductions) fromPrinting(services []SeenService) {
	var native, raw []SeenService
	shared := false
	for _, s := range services {
		switch s.Type {
		case "_ipp._tcp", "_ipps._tcp", "_printer._tcp":
			queue := strings.TrimPrefix(strings.ToLower(s.Properties["rp"]), "/")
			if strings.HasPrefix(queue, "printers/") || strings.HasPrefix(queue, "classes/") {
				shared = true
				d.add(s.evidence(), AttrRole, rolePrintServer, Medium, "mdns-shared-printer")
			} else if queue == "ipp/print" && s.Type != "_printer._tcp" {
				native = append(native, s)
			}
		case "_pdl-datastream._tcp":
			raw = append(raw, s)
		}
	}
	if shared {
		return // the announced model is not the one of the host
	}
	for _, s := range native {
		d.printer(s, Medium, "mdns-ipp-printer")
	}
	if len(native) == 0 {
		for _, s := range raw {
			d.printer(s, Low, "mdns-raw-printer")
		}
	}
}

func (d deductions) printer(s SeenService, c Confidence, rule string) {
	e := s.evidence()
	model := s.Properties["usb_mdl"]
	if model == "" {
		model = s.Properties["ty"]
	}
	d.add(e, AttrType, TypePrinter, c, rule)
	d.add(e, AttrVendor, s.Properties["usb_mfg"], c, rule)
	d.add(e, AttrModel, model, c, rule)
}

// homeKitTypes maps the accessory categories ("ci") that name a product.
// "Other" (1), remote controls (32) and network equipment are left out.
var homeKitTypes = map[string]string{
	"3": TypeIoT, "4": TypeIoT, "5": TypeIoT, "6": TypeIoT, "7": TypeIoT, "8": TypeIoT, "9": TypeIoT, "10": TypeIoT,
	"11": TypeIoT, "12": TypeIoT, "13": TypeIoT, "14": TypeIoT, "15": TypeIoT, "19": TypeIoT, "20": TypeIoT, "21": TypeIoT,
	"22": TypeIoT, "23": TypeIoT, "24": TypeIoT, "25": TypeIoT, "26": TypeIoT, "28": TypeIoT, "29": TypeIoT, "30": TypeIoT,
	"31": TypeIoT, "34": TypeIoT, "35": TypeIoT, "36": TypeIoT,
	"17": TypeCamera, "18": TypeCamera, // camera, video doorbell
}

const homeKitBridge = "2"

// fromHome recognizes home automation products. Home automation software
// announces the same services from a computer, on behalf of others: a bridge
// or a service typical of a computer silences the rule.
func (d deductions) fromHome(services []SeenService) {
	for _, s := range services {
		switch s.Type {
		case "_smb._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_workstation._tcp":
			return
		case "_hap._tcp":
			if s.Properties["ci"] == homeKitBridge {
				return
			}
		}
	}
	for _, s := range services {
		switch s.Type {
		case "_hap._tcp":
			if kind := homeKitTypes[s.Properties["ci"]]; kind != "" {
				d.add(s.evidence(), AttrType, kind, Medium, "mdns-homekit")
				d.add(s.evidence(), AttrModel, s.Properties["md"], Medium, "mdns-homekit")
			}
		case "_matter._tcp":
			d.add(s.evidence(), AttrType, TypeIoT, Low, "mdns-matter")
		}
	}
}

// appleFamilies maps the letters of an Apple model to a type and an OS.
// Samba servers announce other values, such as "Xserve" or "MacSamba".
var appleFamilies = map[string]struct{ kind, os string }{
	"Mac":            {TypeWorkstation, "macOS"},
	"MacBook":        {TypeWorkstation, "macOS"},
	"MacBookAir":     {TypeWorkstation, "macOS"},
	"MacBookPro":     {TypeWorkstation, "macOS"},
	"Macmini":        {TypeWorkstation, "macOS"},
	"MacPro":         {TypeWorkstation, "macOS"},
	"iMac":           {TypeWorkstation, "macOS"},
	"iMacPro":        {TypeWorkstation, "macOS"},
	"iPhone":         {TypeSmartphone, "iOS"},
	"iPad":           {TypeTablet, "iPadOS"},
	"AppleTV":        {TypeIoT, "tvOS"},
	"AudioAccessory": {TypeIoT, ""},
}

var appleModelKeys = map[string]string{
	"_device-info._tcp": "model", "_airplay._tcp": "model", "_raop._tcp": "am", "_companion-link._tcp": "rpmd",
}

func (d deductions) fromService(s SeenService) {
	e := s.evidence()
	switch s.Type {
	case "_device-info._tcp", "_airplay._tcp", "_raop._tcp", "_companion-link._tcp":
		model := s.Properties[appleModelKeys[s.Type]]
		m := appleModel.FindStringSubmatch(model)
		if m == nil {
			return
		}
		family, ok := appleFamilies[m[1]]
		if !ok {
			return
		}
		// Servers imitate a Mac in _device-info to get an icon in the Finder.
		c := Medium
		if s.Type == "_device-info._tcp" && family.kind == TypeWorkstation {
			c = Low
		}
		d.add(e, AttrType, family.kind, c, "mdns-apple-model")
		d.add(e, AttrOS, family.os, c, "mdns-apple-model")
		d.add(e, AttrVendor, "Apple", c, "mdns-apple-model")
		d.add(e, AttrModel, model, c, "mdns-apple-model")
	default:
		if device, ok := strings.CutPrefix(s.Type, UPnPPrefix); ok {
			d.add(e, AttrType, upnpTypes[device], Low, "ssdp-device")
		}
	case "_googlecast._tcp":
		d.add(e, AttrType, TypeIoT, Medium, "mdns-googlecast")
		d.add(e, AttrModel, s.Properties["md"], Medium, "mdns-googlecast")
	}
}

// randomName matches the names under which Apple systems answer for some
// services. They change and identify nothing.
var randomName = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// productNames are set by the manufacturer. Anyone can choose the same name,
// hence the low confidence, and a word that people also use needs a second
// clue: the DHCP client class, a service or the end of the MAC address of the
// device.
var productNames = []struct {
	name                *regexp.Regexp // its group, if any, is the model, or "mac"
	class, service      string
	kind, vendor, model string
	rule                string
}{
	// A Deco may also be the router of the site: its name does not tell.
	{regexp.MustCompile(`^deco-([A-Z]+\d+\w*)$`), "udhcp ", "", TypeAccessPoint, "TP-Link", "Deco ", "name-tplink-deco"},
	{regexp.MustCompile(`^NOVA-[0-9a-f]{12}$`), "", "", TypeAccessPoint, "Tenda", "", "name-tenda-nova"},
	{regexp.MustCompile(`^dreame_vacuum_(\w+)$`), "", "", TypeIoT, "Dreame", "", "name-dreame-vacuum"},
	{regexp.MustCompile(`^blink-sync-module$`), "", "", TypeIoT, "Blink", "Sync Module", "name-blink-sync-module"},
	{regexp.MustCompile(`^Legrand Gateway$`), "", "_hap._tcp", TypeIoT, "Legrand", "", "name-legrand-gateway"},
	{regexp.MustCompile(`^Blink DHCP$`), "", "", TypeIoT, "Blink", "", "name-blink-dhcp"},
	{regexp.MustCompile(`^Reolink$`), "", "", TypeCamera, "Reolink", "", "name-reolink"},
	{regexp.MustCompile(`^RTKB[A-Z]{2}\d{9}$`), "", "", TypeIoT, "Mammotion", "", "name-mammotion-rtk"},
	// An Archer is a router that may only serve as an access point.
	{regexp.MustCompile(`^Archer_((?:A|AX|BE|C)\d+\w*)$`), "", "", "", "TP-Link", "Archer ", "name-tplink-archer"},
	// Default names of Wi-Fi modules: the maker of the device is unknown.
	{regexp.MustCompile(`^(?P<mac>[0-9A-F]{12})-mysimplelink$`), "", "", TypeIoT, "", "", "name-simplelink"},
	{regexp.MustCompile(`^ESP_(?P<mac>[0-9A-F]{6})$`), "", "", TypeIoT, "", "", "name-esp"},
	{regexp.MustCompile(`^WIFIWASHMACHINE-(?P<mac>[0-9a-f]{4})$`), "", "", TypeIoT, "", "", "name-wifi-washmachine"},
}

// appleNames are the default names, with or without the one of the owner:
// "Test-iPhone" or "iPhone-de-Test".
var appleNames = []struct {
	name           *regexp.Regexp
	kind, os, rule string
}{
	{regexp.MustCompile(`(?i)(^|[- ])iphone([- ]|$)`), TypeSmartphone, "iOS", "name-iphone"},
	{regexp.MustCompile(`(?i)(^|[- ])ipad([- ]|$)`), TypeTablet, "iPadOS", "name-ipad"},
	{regexp.MustCompile(`(?i)(^|[- ])watch([- ]|$)`), TypeIoT, "", "name-apple-watch"},
}

// ownMAC tells whether the digits end a MAC address of the device.
func ownMAC(interfaces []Interface, digits string) bool {
	return slices.ContainsFunc(interfaces, func(i Interface) bool {
		return strings.HasSuffix(strings.ReplaceAll(i.MAC, ":", ""), strings.ToLower(digits))
	})
}

func (d deductions) fromName(e Evidence, attributes map[string]Value, services []SeenService, interfaces []Interface) {
	name, _, _ := strings.Cut(e.Value, ".") // DNS suffix
	offers := func(types ...string) bool {
		return slices.ContainsFunc(services, func(s SeenService) bool { return slices.Contains(types, s.Type) })
	}
	for _, p := range productNames {
		m := p.name.FindStringSubmatch(name)
		if m == nil || !strings.HasPrefix(attributes[AttrDHCPVendorClass].Value, p.class) || p.service != "" && !offers(p.service) {
			continue
		}
		model := p.model
		if p.name.SubexpIndex("mac") > 0 {
			if !ownMAC(interfaces, m[1]) {
				continue
			}
		} else if len(m) > 1 {
			model += m[1]
		}
		d.add(e, AttrType, p.kind, Low, p.rule)
		d.add(e, AttrVendor, p.vendor, Low, p.rule)
		d.add(e, AttrModel, model, Low, p.rule)
	}

	// The options of a Mac exclude the other Apple devices.
	options := appleOptions.FindStringSubmatch(attributes[AttrDHCPParameters].Value)
	if options != nil && options[1] != "" || options == nil && !offers("_apple-mobdev2._tcp", "_rdlink._tcp") {
		return
	}
	for _, a := range appleNames {
		if a.name.MatchString(name) {
			d.add(e, AttrType, a.kind, Low, a.rule)
			d.add(e, AttrVendor, "Apple", Low, a.rule)
			d.add(e, AttrOS, a.os, Low, a.rule)
			return
		}
	}
}

var omadaSwitch = regexp.MustCompile(`^Omada Switch (\S+)_\d+(?:\.\d+)*$`)

// fromOmada reads the product name, sent through DHCP and LLDP.
func (d deductions) fromOmada(e Evidence) {
	if m := omadaSwitch.FindStringSubmatch(e.Value); m != nil {
		d.add(e, AttrVendor, "TP-Link", Medium, "omada-switch")
		d.add(e, AttrModel, m[1], Medium, "omada-switch")
	}
}

var sonosServer = regexp.MustCompile(` Sonos/\S+ \((ZP\w+)\)$`)

// fromSonos prefers the commercial name, only announced through AirPlay, to
// the internal code of the product.
func (d deductions) fromSonos(services []SeenService) {
	for _, s := range services {
		if s.Type != UPnPPrefix+"ZonePlayer" {
			continue
		}
		m := sonosServer.FindStringSubmatch(s.Properties["server"])
		if m == nil {
			continue
		}
		e, model := s.evidence(), m[1]
		for _, a := range services {
			if a.Type == "_airplay._tcp" && a.Properties["model"] != "" {
				e, model = a.evidence(), a.Properties["model"]
			}
		}
		d.add(s.evidence(), AttrVendor, "Sonos", Low, "ssdp-sonos")
		d.add(e, AttrModel, model, Low, "ssdp-sonos")
		return
	}
}

func (s SeenService) evidence() Evidence {
	return Evidence{Source: s.Source, ObservedAt: s.LastSeen, first: s.FirstSeen}
}

// summarizeType refuses to pick between equally reliable types.
func summarizeType(v Value) string {
	if v.Value == "" || slices.ContainsFunc(v.Conflicts, func(e Evidence) bool { return e.Confidence >= v.Confidence }) {
		return TypeUnknown
	}
	return v.Value
}

// State tells how fresh the knowledge of a device is.
type State string

const (
	StateRecent       State = "recent"       // seen on the LAN within the threshold
	StateStale        State = "stale"        // not seen any more, although the probe was listening
	StateExternal     State = "external"     // only mentioned by another source
	StateUndetermined State = "undetermined" // the probe did not listen enough to tell
)

// Interval is a period of time.
type Interval struct{ Start, End time.Time }

// Freshness sets the reference point of device states.
type Freshness struct {
	Now         time.Time
	RecentAfter time.Duration         // age at which a sighting stops being recent
	Listened    map[string][]Interval // when each segment was really heard
}

// missed reports whether the probe listened long enough since the device was
// last seen. Without that, silence says nothing: an interruption must not
// make every device disappear.
func (f Freshness) missed(d Device) bool {
	segments := make(map[string]bool)
	for _, a := range d.Addresses {
		segments[a.Segment] = true
	}
	for _, i := range d.Interfaces {
		if i.Segment != "" {
			segments[i.Segment] = true
		}
	}
	if len(segments) == 0 { // the segment of a universal MAC is not kept
		for name := range f.Listened {
			segments[name] = true
		}
	}
	for name := range segments {
		var heard time.Duration
		for _, p := range f.Listened[name] {
			start, end := p.Start, p.End
			if start.Before(*d.LastSeen) {
				start = *d.LastSeen
			}
			if end.After(f.Now) {
				end = f.Now
			}
			heard += max(0, end.Sub(start))
		}
		if heard < f.RecentAfter {
			return false
		}
	}
	return len(segments) > 0
}

func (f Freshness) state(d Device) State {
	switch {
	case d.LastSeen == nil && d.DocumentedAt == nil:
		return StateUndetermined
	case d.LastSeen == nil:
		return StateExternal
	case d.LastSeen.After(f.Now): // the clock went backwards
		return StateUndetermined
	case f.Now.Sub(*d.LastSeen) <= f.RecentAfter:
		return StateRecent
	case !f.missed(d):
		return StateUndetermined
	}
	return StateStale
}
