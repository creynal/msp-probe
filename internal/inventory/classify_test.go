package inventory

import (
	"strings"
	"testing"
	"time"
)

func offering(o Observation, kind string, properties map[string]string) Observation {
	o.Source = "mdns"
	o.Services = append(o.Services, Service{Type: kind, Instance: "Test", Properties: properties})
	return o
}

// described consolidates distinct observations of one device without a database.
func described(t *testing.T, list ...Observation) Device {
	t.Helper()
	d := Device{Attributes: map[string]Value{}}
	facts := make(map[string][]Evidence)
	for _, o := range list {
		if err := o.Validate(); err != nil {
			t.Fatal(err)
		}
		if o.MAC != "" {
			d.Interfaces = append(d.Interfaces, Interface{MAC: o.MAC})
		}
		for _, a := range o.Attributes {
			facts[a.Name] = append(facts[a.Name], Evidence{Value: a.Value, Source: o.Source, Confidence: a.Confidence,
				Rule: a.Rule, ObservedAt: o.ObservedAt, first: o.ObservedAt})
		}
		for _, s := range o.Services {
			d.Services = append(d.Services, SeenService{Service: s, Source: o.Source, FirstSeen: o.ObservedAt, LastSeen: o.ObservedAt})
		}
	}
	d.describe(facts)
	return d
}

func TestClassification(t *testing.T) {
	type props = map[string]string
	class := func(value string) Observation { return seen(1, macA).attr("dhcp", AttrDHCPVendorClass, value, Medium) }
	service := func(kind string, properties props) Observation { return offering(seen(1, macA), kind, properties) }
	options := func(value string) Observation { return seen(1, macA).attr("dhcp", AttrDHCPParameters, value, Medium) }
	named := func(value string) Observation { return seen(1, macA).attr("dhcp", AttrName, value, Medium) }
	answer := func(source, name, value string) Observation { return seen(1, macA).attr(source, name, value, Medium) }
	role := func(source, value string) Observation { return seen(1, macA).attr(source, AttrRole, value, Medium) }

	domain := func(value string) Observation { return seen(1, macA).attr("ldap", AttrOS, value, High) }
	managed := func(object, services string) Observation {
		return seen(1, macA).attr("snmp", AttrSNMPObject, object, High).attr("snmp", AttrSNMPServices, services, High)
	}
	browser := func(value string) Observation { return seen(1, macA).attr("netbios", AttrNetBIOSServer, value, Medium) }
	lldp := func(capabilities, description string) Observation {
		return seen(1, macA).attr("lldp", AttrLLDPCapabilities, capabilities, Medium).attr("lldp", AttrLLDPDescription, description, Medium)
	}

	for _, tt := range []struct {
		name                        string
		kind, vendor, model, os, by string // by: rule of the type
		confidence                  Confidence
		facts                       []Observation
	}{
		{name: "presence only", kind: TypeUnknown, facts: []Observation{seen(1, macA)}},
		{name: "windows may be a server", kind: TypeUnknown, os: "Windows", facts: []Observation{class("MSFT 5.0")}},
		{name: "windows options", kind: TypeUnknown, os: "Windows",
			facts: []Observation{class("MSFT 5.0"), options("1,3,6,15,31,33,43,44,46,47,119,121,249,252")}},
		{name: "older windows options", kind: TypeUnknown, os: "Windows",
			facts: []Observation{class("MSFT 5.0"), options("1,15,3,6,44,46,47,31,33,249,43")}},
		{name: "router imitating windows", kind: TypeUnknown,
			facts: []Observation{class("MSFT 5.0"), options("1,3,6,12,15,28,33,42,121,249")}},
		{name: "windows variant", kind: TypeUnknown, facts: []Observation{class("MSFT 5.0 XBOX")}},
		{name: "android may be a television", kind: TypeUnknown, os: "Android", facts: []Observation{class("android-dhcp-14")}},
		{name: "malformed android", kind: TypeUnknown, facts: []Observation{class("android-dhcp-x")}},
		{name: "cisco phone", kind: TypeIPPhone, vendor: "Cisco", model: "CP-8841", by: "dhcp-class-cisco-phone", confidence: Medium,
			facts: []Observation{class("Cisco Systems, Inc. IP Phone CP-8841")}},
		{name: "cisco phone without model", kind: TypeIPPhone, vendor: "Cisco", by: "dhcp-class-cisco-phone", confidence: Medium,
			facts: []Observation{class("Cisco Systems, Inc. IP Phone")}},

		{name: "dhcp server alone", kind: TypeUnknown, facts: []Observation{role("dhcp", "dhcp_server")}},
		{name: "ipv6 router alone", kind: TypeUnknown, facts: []Observation{role("ndp", "ipv6_router")}},
		{name: "box", kind: TypeRouter, by: "gateway-roles", confidence: Low,
			facts: []Observation{role("dhcp", "dhcp_server"), role("ndp", "ipv6_router")}},

		{name: "ipp printer", kind: TypePrinter, vendor: "ACME", model: "ACME Laser", by: "mdns-ipp-printer", confidence: Medium,
			facts: []Observation{service("_ipp._tcp", props{"rp": "ipp/print", "ty": "ACME Laser", "usb_mfg": "ACME"})}},
		{name: "raw printer", kind: TypePrinter, model: "Old", by: "mdns-raw-printer", confidence: Low,
			facts: []Observation{service("_pdl-datastream._tcp", props{"ty": "Old"})}},
		{name: "printing service without queue", kind: TypeUnknown, facts: []Observation{service("_ipp._tcp", props{"ty": "ACME"})}},
		{name: "print server with several drivers", kind: TypeUnknown,
			facts: []Observation{service("_ipp._tcp", props{"rp": "ipp/print/laser", "ty": "ACME"})}},
		{name: "shared printer", kind: TypeUnknown,
			facts: []Observation{service("_ipp._tcp", props{"rp": "printers/laser", "ty": "ACME"})}},
		{name: "shared printer hides native queues", kind: TypeUnknown,
			facts: []Observation{service("_ipp._tcp", props{"rp": "/classes/all"}), service("_ipps._tcp", props{"rp": "ipp/print"}), service("_pdl-datastream._tcp", nil)}},

		{name: "mac announced for the finder", kind: TypeWorkstation, vendor: "Apple", model: "Mac14,2", os: "macOS", by: "mdns-apple-model", confidence: Low,
			facts: []Observation{service("_device-info._tcp", props{"model": "Mac14,2"})}},
		{name: "mac announced by airplay", kind: TypeWorkstation, vendor: "Apple", model: "iMac21,1", os: "macOS", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{service("_airplay._tcp", props{"model": "iMac21,1"})}},
		{name: "ipad", kind: TypeTablet, vendor: "Apple", model: "iPad13,4", os: "iPadOS", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{service("_airplay._tcp", props{"model": "iPad13,4"})}},
		{name: "speaker without known os", kind: TypeIoT, vendor: "Apple", model: "AudioAccessory5,1", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{service("_airplay._tcp", props{"model": "AudioAccessory5,1"})}},
		{name: "samba server", kind: TypeUnknown, facts: []Observation{service("_device-info._tcp", props{"model": "Xserve"})}},
		{name: "samba server with a colour", kind: TypeUnknown, facts: []Observation{service("_device-info._tcp", props{"model": "MacPro7,1@ECOLOR=226,226,224"})}},
		{name: "unknown family", kind: TypeUnknown, facts: []Observation{service("_airplay._tcp", props{"model": "ACME1,1"})}},
		{name: "model of another service", kind: TypeUnknown, facts: []Observation{service("_smb._tcp", props{"model": "Mac14,2"})}},
		{name: "cast", kind: TypeIoT, model: "TV", by: "mdns-googlecast", confidence: Medium,
			facts: []Observation{service("_googlecast._tcp", props{"md": "TV"})}},

		{name: "airplay audio", kind: TypeIoT, vendor: "Apple", model: "AppleTV6,2", os: "tvOS", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{service("_raop._tcp", props{"am": "AppleTV6,2"})}},
		{name: "airplay audio software", kind: TypeUnknown, facts: []Observation{service("_raop._tcp", props{"am": "ShairportSync"})}},
		{name: "apple companion", kind: TypeWorkstation, vendor: "Apple", model: "Mac14,2", os: "macOS", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{service("_companion-link._tcp", props{"rpmd": "Mac14,2"})}},

		{name: "apple dhcp options", kind: TypeUnknown, vendor: "Apple", facts: []Observation{options("1,121,3,6,15,108,114,119,162,252")}},
		{name: "older apple dhcp options", kind: TypeUnknown, vendor: "Apple", facts: []Observation{options("1,121,3,6,15,119,252")}},
		{name: "mac dhcp options", kind: TypeWorkstation, vendor: "Apple", os: "macOS", by: "dhcp-options-mac", confidence: Low,
			facts: []Observation{options("1,121,3,6,15,108,114,119,162,252,95,44,46")}},
		{name: "same options in another order", kind: TypeUnknown, facts: []Observation{options("1,3,6,15,119,121,252")}},
		{name: "longer list", kind: TypeUnknown, facts: []Observation{options("1,121,3,6,15,119,252,42")}},
		{name: "apple options of a known device", kind: TypeIoT, vendor: "Apple", model: "AppleTV6,2", os: "tvOS", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{options("1,121,3,6,15,119,252"), service("_airplay._tcp", props{"model": "AppleTV6,2"})}},

		{name: "iphone", kind: TypeSmartphone, vendor: "Apple", os: "iOS", by: "name-iphone", confidence: Low,
			facts: []Observation{named("Test-iPhone"), options("1,121,3,6,15,108,114,119,162,252")}},
		{name: "french iphone", kind: TypeSmartphone, vendor: "Apple", os: "iOS", by: "name-iphone", confidence: Low,
			facts: []Observation{named("iPhone-de-Test"), service("_apple-mobdev2._tcp", nil)}},
		{name: "ipad by name", kind: TypeTablet, vendor: "Apple", os: "iPadOS", by: "name-ipad", confidence: Low,
			facts: []Observation{named("iPad"), service("_rdlink._tcp", nil)}},
		{name: "watch", kind: TypeIoT, vendor: "Apple", by: "name-apple-watch", confidence: Low,
			facts: []Observation{named("Watch"), options("1,121,3,6,15,108,114,119,162,252")}},
		{name: "iphone name alone", kind: TypeUnknown, facts: []Observation{named("Test-iPhone")}},
		{name: "windows named iphone", kind: TypeUnknown, os: "Windows", facts: []Observation{named("iPhone"), class("MSFT 5.0")}},
		{name: "iphone inside a word", kind: TypeUnknown, vendor: "Apple",
			facts: []Observation{named("myiphones"), options("1,121,3,6,15,119,252")}},
		{name: "mac named iphone", kind: TypeWorkstation, vendor: "Apple", os: "macOS", by: "dhcp-options-mac", confidence: Low,
			facts: []Observation{named("iPhone-tests"), options("1,121,3,6,15,119,252,95,44,46")}},
		{name: "announced model beats the name", kind: TypeWorkstation, vendor: "Apple", model: "Mac14,2", os: "macOS", by: "mdns-apple-model", confidence: Medium,
			facts: []Observation{named("iPad"), options("1,121,3,6,15,119,252"), service("_airplay._tcp", props{"model": "Mac14,2"})}},

		{name: "deco", kind: TypeAccessPoint, vendor: "TP-Link", model: "Deco PX50", by: "name-tplink-deco", confidence: Low,
			facts: []Observation{named("deco-PX50"), class("udhcp 1.22.1")}},
		{name: "deco with a domain", kind: TypeAccessPoint, vendor: "TP-Link", model: "Deco X20", by: "name-tplink-deco", confidence: Low,
			facts: []Observation{named("deco-X20.lan"), class("udhcp 1.22.1")}},
		{name: "computer of a decorator", kind: TypeUnknown, os: "Windows", facts: []Observation{named("deco-PC1"), class("MSFT 5.0")}},
		{name: "deco without dhcp class", kind: TypeUnknown, facts: []Observation{named("deco-PC1")}},
		{name: "decorator", kind: TypeUnknown, facts: []Observation{named("decorateur-1"), class("udhcp 1.22.1")}},
		{name: "tenda nova", kind: TypeAccessPoint, vendor: "Tenda", by: "name-tenda-nova", confidence: Low,
			facts: []Observation{named("NOVA-001122aabbcc")}},
		{name: "computer named nova", kind: TypeUnknown, facts: []Observation{named("NOVA-01")}},
		{name: "dreame vacuum", kind: TypeIoT, vendor: "Dreame", model: "r2209", by: "name-dreame-vacuum", confidence: Low,
			facts: []Observation{named("dreame_vacuum_r2209")}},
		{name: "blink sync module", kind: TypeIoT, vendor: "Blink", model: "Sync Module", by: "name-blink-sync-module", confidence: Low,
			facts: []Observation{named("blink-sync-module")}},
		{name: "blink camera", kind: TypeIoT, vendor: "Blink", by: "name-blink-dhcp", confidence: Low,
			facts: []Observation{named("Blink DHCP")}},
		{name: "computer named blink", kind: TypeUnknown, facts: []Observation{named("Blink")}},
		{name: "reolink", kind: TypeCamera, vendor: "Reolink", by: "name-reolink", confidence: Low,
			facts: []Observation{named("Reolink")}},
		{name: "computer that views the cameras", kind: TypeUnknown, facts: []Observation{named("Reolink-PC")}},
		{name: "mammotion rtk station", kind: TypeIoT, vendor: "Mammotion", by: "name-mammotion-rtk", confidence: Low,
			facts: []Observation{named("RTKBEU001122334")}},
		{name: "other rtk name", kind: TypeUnknown, facts: []Observation{named("RTKBASE01")}},
		{name: "archer may be a router or an access point", kind: TypeUnknown, vendor: "TP-Link", model: "Archer AX50",
			facts: []Observation{named("Archer_AX50"), class("MSFT 5.0"), options("1,3,6,12,15,28,33,42,121,249")}},
		{name: "computer named archer", kind: TypeUnknown, facts: []Observation{named("Archer_PC1")}},
		{name: "simplelink", kind: TypeIoT, by: "name-simplelink", confidence: Low,
			facts: []Observation{named("00112200000A-mysimplelink")}},
		{name: "simplelink with another mac", kind: TypeUnknown, facts: []Observation{named("00112200000B-mysimplelink")}},
		{name: "esp", kind: TypeIoT, by: "name-esp", confidence: Low, facts: []Observation{named("ESP_00000A")}},
		{name: "esp with another mac", kind: TypeUnknown, facts: []Observation{named("ESP_00000B")}},
		{name: "washing machine", kind: TypeIoT, by: "name-wifi-washmachine", confidence: Low,
			facts: []Observation{named("WIFIWASHMACHINE-000a")}},
		{name: "washing machine with another mac", kind: TypeUnknown, facts: []Observation{named("WIFIWASHMACHINE-000b")}},
		{name: "legrand gateway", kind: TypeIoT, vendor: "Legrand", by: "name-legrand-gateway", confidence: Low,
			facts: []Observation{named("Legrand Gateway"), service("_hap._tcp", props{"ci": "2"})}},
		{name: "legrand gateway without homekit", kind: TypeUnknown, facts: []Observation{named("Legrand Gateway")}},

		{name: "omada switch", kind: TypeSwitch, vendor: "TP-Link", model: "ES205GP", by: "lldp-bridge", confidence: Low,
			facts: []Observation{class("Omada Switch ES205GP_1.0"), lldp("bridge", "Omada Switch ES205GP_1.0")}},
		{name: "sonos", kind: TypeIoT, vendor: "Sonos", model: "One", by: "ssdp-device", confidence: Low,
			facts: []Observation{service("upnp:ZonePlayer", props{"server": "Linux UPnP/1.0 Sonos/92.0-71170 (ZPS13)"}), service("_airplay._tcp", props{"model": "One"})}},
		{name: "sonos without airplay", kind: TypeIoT, vendor: "Sonos", model: "ZPS13", by: "ssdp-device", confidence: Low,
			facts: []Observation{service("upnp:ZonePlayer", props{"server": "Linux UPnP/1.0 Sonos/92.0-71170 (ZPS13)"})}},
		{name: "box sharing files", kind: TypeRouter, by: "ssdp-device", confidence: Low,
			facts: []Observation{service("upnp:InternetGatewayDevice", nil), service("_smb._tcp", nil), service("_workstation._tcp", nil)}},

		{name: "homekit lamp", kind: TypeIoT, model: "Lamp", by: "mdns-homekit", confidence: Medium,
			facts: []Observation{service("_hap._tcp", props{"ci": "5", "md": "Lamp"})}},
		{name: "homekit camera", kind: TypeCamera, model: "Cam", by: "mdns-homekit", confidence: Medium,
			facts: []Observation{service("_hap._tcp", props{"ci": "17", "md": "Cam"})}},
		{name: "homekit bridge may be software", kind: TypeUnknown, facts: []Observation{service("_hap._tcp", props{"ci": "2", "md": "homebridge"})}},
		{name: "accessories behind a bridge", kind: TypeUnknown,
			facts: []Observation{service("_hap._tcp", props{"ci": "2"}), service("_hap._tcp", props{"ci": "17", "md": "Cam"})}},
		{name: "homekit without category", kind: TypeUnknown, facts: []Observation{service("_hap._tcp", props{"md": "Lamp"})}},
		{name: "homekit other category", kind: TypeUnknown, facts: []Observation{service("_hap._tcp", props{"ci": "1"})}},
		{name: "homekit invalid category", kind: TypeUnknown, facts: []Observation{service("_hap._tcp", props{"ci": "5x"})}},
		{name: "homekit on a computer", kind: TypeUnknown,
			facts: []Observation{service("_hap._tcp", props{"ci": "5"}), service("_smb._tcp", nil)}},
		{name: "matter", kind: TypeIoT, by: "mdns-matter", confidence: Low, facts: []Observation{service("_matter._tcp", nil)}},
		{name: "matter on a computer", kind: TypeUnknown,
			facts: []Observation{service("_matter._tcp", nil), service("_workstation._tcp", nil)}},

		{name: "domain workstation", kind: TypeWorkstation, os: "Windows 11 Pro", by: "ldap-windows-workstation", confidence: High, facts: []Observation{domain("Windows 11 Pro")}},
		{name: "domain server", kind: TypeServer, os: "Windows Server 2022 Standard", by: "ldap-windows-server", confidence: High, facts: []Observation{domain("Windows Server 2022 Standard")}},
		{name: "shared desktops", kind: TypeUnknown, os: "Windows 11 Enterprise multi-session", facts: []Observation{domain("Windows 11 Enterprise multi-session")}},
		{name: "other system of the domain", kind: TypeUnknown, os: "Ubuntu", facts: []Observation{domain("Ubuntu")}},
		{name: "same text from another source", kind: TypeUnknown, os: "Windows 11 Pro", facts: []Observation{seen(1, macA).attr("mdns", AttrOS, "Windows 11 Pro", High)}},
		{name: "directory controller", kind: TypeServer, by: "ldap-domain-controller", confidence: High, facts: []Observation{role("ldap", "domain_controller")}},
		{name: "domain workstation sharing a printer", kind: TypeWorkstation, os: "Windows 11 Pro", by: "ldap-windows-workstation", confidence: High,
			facts: []Observation{domain("Windows 11 Pro"), class("MSFT 5.0"), service("_ipp._tcp", props{"rp": "ipp/print"})}},
		{name: "windows workstation", kind: TypeWorkstation, os: "Windows", by: "netbios-windows-workstation", confidence: Low, facts: []Observation{browser("0x00011003")}},
		{name: "windows server", kind: TypeServer, os: "Windows", by: "netbios-windows-server", confidence: Medium, facts: []Observation{browser("0x00009003")}},
		{name: "domain controller", kind: TypeServer, os: "Windows", by: "netbios-domain-controller", confidence: Medium, facts: []Observation{browser("0x0084102b")}},
		{name: "samba", kind: TypeUnknown, facts: []Observation{browser("0x00809a03")}},
		{name: "windows 95", kind: TypeUnknown, facts: []Observation{browser("0x00402003")}},
		{name: "printer imitating windows", kind: TypePrinter, os: "Windows", by: "mdns-ipp-printer", confidence: Medium,
			facts: []Observation{browser("0x00001203"), service("_ipp._tcp", props{"rp": "ipp/print"})}},
		{name: "switch", kind: TypeSwitch, by: "lldp-bridge", confidence: Low, facts: []Observation{lldp("bridge", "ACME SW-24")}},
		{name: "hypervisor", kind: TypeUnknown, facts: []Observation{lldp("bridge", "Debian GNU/Linux 13 Linux 6.12")}},
		{name: "routing switch or firewall", kind: TypeUnknown, facts: []Observation{lldp("bridge,router", "ACME")}},
		{name: "router", kind: TypeRouter, by: "lldp-router", confidence: Low, facts: []Observation{lldp("router", "ACME")}},
		{name: "phone with a port", kind: TypeIPPhone, by: "lldp-telephone", confidence: Medium, facts: []Observation{lldp("bridge,telephone", "ACME")}},
		{name: "access point", kind: TypeAccessPoint, by: "lldp-wlan", confidence: Medium, facts: []Observation{lldp("bridge,wlan", "ACME Linux")}},
		{name: "box with wifi", kind: TypeUnknown, facts: []Observation{lldp("bridge,wlan,router", "ACME")}},
		{name: "station", kind: TypeUnknown, facts: []Observation{lldp("station", "ACME")}},
		{name: "upnp gateway", kind: TypeRouter, by: "ssdp-device", confidence: Low, facts: []Observation{service("upnp:InternetGatewayDevice", nil)}},
		{name: "upnp media renderer may be a computer", kind: TypeUnknown, facts: []Observation{service("upnp:MediaRenderer", nil)}},

		{name: "debian by ssh", kind: TypeUnknown, os: "Debian", facts: []Observation{answer("ssh", AttrSSHBanner, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")}},
		{name: "windows by ssh", kind: TypeUnknown, os: "Windows", facts: []Observation{answer("ssh", AttrSSHBanner, "SSH-2.0-OpenSSH_for_Windows_9.5")}},
		{name: "embedded ssh", kind: TypeUnknown, facts: []Observation{answer("ssh", AttrSSHBanner, "SSH-2.0-dropbear_2022.83")}},
		{name: "mikrotik by ssh", kind: TypeUnknown, vendor: "MikroTik", facts: []Observation{answer("ssh", AttrSSHBanner, "SSH-2.0-ROSSSH")}},
		{name: "hp printer by http", kind: TypePrinter, vendor: "HP", model: "HP LaserJet Pro M404dn", by: "http-hp-printer", confidence: Low,
			facts: []Observation{answer("http", AttrHTTPServer, "HP HTTP Server; HP LaserJet Pro M404dn - W1A53A;")}},
		{name: "reolink by http", kind: TypeCamera, vendor: "Reolink", by: "http-reolink", confidence: Low,
			facts: []Observation{answer("http", AttrHTTPTitle, "Reolink")}},
		{name: "article about a camera", kind: TypeUnknown, facts: []Observation{answer("http", AttrHTTPTitle, "My Reolink notes")}},
		{name: "synology by http", kind: TypeStorage, vendor: "Synology", by: "http-synology", confidence: Low,
			facts: []Observation{answer("http", AttrHTTPTitle, "nas - Synology DiskStation")}},
		{name: "iis", kind: TypeUnknown, os: "Windows", facts: []Observation{answer("http", AttrHTTPServer, "Microsoft-IIS/10.0")}},
		{name: "windows 11 by smb", kind: TypeWorkstation, os: "Windows", by: "smb-build", confidence: Medium,
			facts: []Observation{answer("smb", AttrSMBBuild, "10.0.22631")}},
		{name: "windows server by smb", kind: TypeServer, os: "Windows", by: "smb-build", confidence: Medium,
			facts: []Observation{answer("smb", AttrSMBBuild, "10.0.20348")}},
		{name: "build shared by a client and a server", kind: TypeUnknown, os: "Windows", facts: []Observation{answer("smb", AttrSMBBuild, "10.0.26100")}},
		{name: "rdp with nla", kind: TypeUnknown, os: "Windows", facts: []Observation{answer("rdp", AttrRDPSecurity, "nla")}},
		{name: "rdp may be linux", kind: TypeUnknown, facts: []Observation{answer("rdp", AttrRDPSecurity, "tls")}},

		{name: "snmp switch", kind: TypeSwitch, vendor: "Cisco", by: "snmp-link-layer", confidence: Low, facts: []Observation{managed("1.3.6.1.4.1.9.1.1208", "2")}},
		{name: "snmp routing switch or router", kind: TypeUnknown, vendor: "HP", facts: []Observation{managed("1.3.6.1.4.1.11.2.3.7.11.1", "6")}},
		{name: "snmp generic agent", kind: TypeUnknown, facts: []Observation{managed("1.3.6.1.4.1.8072.3.2.10", "72")}},
		{name: "snmp firewall", kind: TypeFirewall, vendor: "Fortinet", by: "snmp-fortigate", confidence: Medium, facts: []Observation{managed("1.3.6.1.4.1.12356.101.1.641", "78")}},
		{name: "snmp printer with a network card of another maker", kind: TypePrinter, vendor: "HP", by: "snmp-printer", confidence: High, facts: []Observation{
			managed("1.3.6.1.4.1.11.2.3.9.1", "2").attr("snmp", AttrSNMPProfile, ProfilePrinter, High)}},
		{name: "snmp ups", kind: TypePower, vendor: "APC", by: "snmp-ups", confidence: High, facts: []Observation{
			managed("1.3.6.1.4.1.318.1.3.27", "72").attr("snmp", AttrSNMPProfile, ProfileUPS, High)}},
		{name: "snmp other fortinet", kind: TypeUnknown, vendor: "Fortinet", facts: []Observation{managed("1.3.6.1.4.1.12356.101.10", "78")}},
		{name: "snmp windows server", kind: TypeServer, os: "Windows", by: "snmp-windows-server", confidence: Medium, facts: []Observation{managed("1.3.6.1.4.1.311.1.1.3.1.2", "76")}},
		{name: "snmp without enterprise", kind: TypeUnknown, facts: []Observation{managed("0.0", "2")}},
		{name: "a managed source wins", kind: TypeServer, os: "Windows Server 2025", by: "ldap-windows-server", confidence: High,
			facts: []Observation{service("_ipp._tcp", props{"rp": "ipp/print"}), class("MSFT 5.0"),
				seen(1, macA).attr("ldap", AttrType, TypeServer, High), seen(1, macA).attr("ldap", AttrOS, "Windows Server 2025", High)}},
		{name: "a better hint wins", kind: TypePrinter, by: "mdns-ipp-printer", confidence: Medium,
			facts: []Observation{service("_ipp._tcp", props{"rp": "ipp/print"}), role("dhcp", "dhcp_server"), role("ndp", "ipv6_router")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := described(t, tt.facts...)
			kind := d.Attributes[AttrType]
			if d.Type != tt.kind || kind.Rule != tt.by || kind.Confidence != tt.confidence {
				t.Errorf("type = %q, evidence %+v", d.Type, kind)
			}
			for name, want := range map[string]string{AttrVendor: tt.vendor, AttrModel: tt.model, AttrOS: tt.os} {
				if got := d.Attributes[name].Value; got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

// Apple systems answer under a random name for some services.
func TestRandomNamesAreIgnored(t *testing.T) {
	const random = "0f0e0d0c-1111-4222-8333-444455556666"
	name := func(minute int, value string) Observation {
		return seen(minute, macA).attr("mdns", AttrName, value, Medium)
	}
	d := described(t, name(1, "Test-iPhone"), name(2, random), name(3, "Test-iPhone"), name(4, strings.ToUpper(random)))
	if v := d.Attributes[AttrName]; v.Value != "Test-iPhone" || len(v.Conflicts) != 0 {
		t.Errorf("name = %+v", v)
	}
	if v, ok := described(t, name(1, random)).Attributes[AttrName]; ok {
		t.Errorf("random name kept: %+v", v)
	}
	if v := described(t, name(1, random+"-pc")).Attributes[AttrName]; v.Value != random+"-pc" {
		t.Errorf("longer name = %+v", v)
	}
}

func TestEquallyReliableTypesStayUnknown(t *testing.T) {
	f := newFixture(t)
	f.apply(offering(seen(1, macA), "_ipp._tcp", map[string]string{"rp": "ipp/print"}))
	f.apply(offering(seen(2, macA), "_googlecast._tcp", nil))
	d := f.want(1)[0]
	if v := d.Attributes[AttrType]; d.Type != TypeUnknown || len(v.Conflicts) != 1 || v.Value == v.Conflicts[0].Value {
		t.Errorf("type = %q, evidence %+v", d.Type, v)
	}
}

func TestDeductionsKeepTheirDate(t *testing.T) {
	f := newFixture(t)
	f.apply(seen(1, macA).attr("dhcp", AttrRole, "dhcp_server", Medium))
	f.apply(seen(3, macA).attr("ndp", AttrRole, "ipv6_router", Medium))
	f.apply(seen(9, macA).attr("dhcp", AttrRole, "dhcp_server", Medium))
	v := f.want(1)[0].Attributes[AttrType]
	if v.Source != "dhcp+ndp" || !v.ObservedAt.Equal(at(3)) {
		t.Errorf("type = %+v, want the date of the oldest confirmation", v)
	}
}

func TestPrintServerRole(t *testing.T) {
	f := newFixture(t)
	for i, queue := range []string{"printers/a", "printers/b"} {
		o := offering(seen(i, macA), "_ipp._tcp", map[string]string{"rp": queue})
		o.Services[0].Instance = queue
		f.apply(o)
	}
	roles := f.want(1)[0].Roles
	if len(roles) != 1 || roles[0].Value != "print_server" || !roles[0].ObservedAt.Equal(at(1)) {
		t.Errorf("roles = %+v", roles)
	}
}

func TestState(t *testing.T) {
	when := func(minute int) *time.Time { v := at(minute); return &v }
	f := Freshness{Now: at(60), RecentAfter: 15 * time.Minute, Listened: map[string][]Interval{"eth0": {{at(0), at(60)}}}}
	for _, tt := range []struct {
		name             string
		seen, documented *time.Time
		want             State
	}{
		{"just seen", when(60), nil, StateRecent},
		{"at the threshold", when(45), nil, StateRecent},
		{"past the threshold", when(44), nil, StateStale},
		{"a recent mention is not presence", when(1), when(60), StateStale},
		{"never seen", nil, when(60), StateExternal},
		{"seen in the future", when(61), nil, StateUndetermined},
		{"no date", nil, nil, StateUndetermined},
	} {
		if got := f.state(Device{LastSeen: tt.seen, DocumentedAt: tt.documented}); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// Silence only counts while the probe was really listening.
func TestStateAfterAnInterruption(t *testing.T) {
	on := func(segment string) Device {
		last := at(10)
		return Device{LastSeen: &last, Addresses: []Address{{IP: "192.168.1.10", Segment: segment}}}
	}
	macOnly := on("eth0")
	macOnly.Addresses = nil
	moved := on("eth0")
	moved.Interfaces = []Interface{{Private: true, Segment: "eth1"}}
	for _, tt := range []struct {
		name     string
		device   Device
		listened map[string][]Interval
		want     State
	}{
		{"never listened", on("eth0"), nil, StateUndetermined},
		{"stopped right after", on("eth0"), map[string][]Interval{"eth0": {{at(0), at(12)}}}, StateUndetermined},
		{"just restarted", on("eth0"), map[string][]Interval{"eth0": {{at(0), at(12)}, {at(48), at(60)}}}, StateUndetermined},
		{"listened long enough before stopping", on("eth0"), map[string][]Interval{"eth0": {{at(0), at(25)}}}, StateStale},
		{"listened long enough in several parts", on("eth0"), map[string][]Interval{"eth0": {{at(0), at(12)}, {at(20), at(28)}, {at(50), at(60)}}}, StateStale},
		{"another segment was heard", on("eth1"), map[string][]Interval{"eth0": {{at(0), at(60)}}}, StateUndetermined},
		{"unknown segment, all heard", macOnly, map[string][]Interval{"eth0": {{at(0), at(60)}}}, StateStale},
		{"unknown segment, one silent", macOnly, map[string][]Interval{"eth0": {{at(0), at(60)}}, "eth1": {{at(0), at(12)}}}, StateUndetermined},
		{"moved, one segment silent", moved, map[string][]Interval{"eth0": {{at(0), at(60)}}}, StateUndetermined},
		{"periods in the future", on("eth0"), map[string][]Interval{"eth0": {{at(0), at(12)}, {at(58), at(90)}}}, StateUndetermined},
	} {
		f := Freshness{Now: at(60), RecentAfter: 15 * time.Minute, Listened: tt.listened}
		if got := f.state(tt.device); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
