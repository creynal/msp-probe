package decode

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	ssdpPort        = 1900
	maxSSDPHeaders  = 64
	upnpInstance    = "upnp" // one per type: the identifiers may be random
	ssdpNotifyFirst = "NOTIFY * HTTP/1.1"
)

var (
	ssdpGroup4 = netip.MustParseAddr("239.255.255.250")
	ssdpGroup6 = netip.MustParseAddr("ff02::c")

	upnpDevice = regexp.MustCompile(`^(?:urn|uuid:[^:]{1,64}::urn):[A-Za-z0-9.-]{1,64}:device:([A-Za-z0-9_-]{1,64})(?::[0-9]{1,4})?$`)
)

// ssdp reads the announcements of UPnP devices. Their address is only
// compared with the source: it is neither kept nor ever visited.
func (p packet) ssdp(src netip.Addr, b []byte) ([]inventory.Observation, error) {
	o := p.presence("ssdp", p.source)
	o.IPs = []netip.Addr{src}
	first, rest, ok := strings.Cut(string(b), "\r\n")
	if !ok {
		return nil, errors.New("SSDP : message invalide")
	}
	if first != ssdpNotifyFirst {
		return []inventory.Observation{o}, nil // a search says nothing about its sender
	}
	headers := make(map[string]string)
	for range maxSSDPHeaders {
		var line string
		line, rest, ok = strings.Cut(rest, "\r\n")
		if !ok {
			return nil, errors.New("SSDP : message tronqué")
		}
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.ToUpper(strings.TrimSpace(name))
		if _, repeated := headers[name]; !ok || repeated {
			return nil, errors.New("SSDP : en-tête invalide")
		}
		headers[name] = strings.TrimSpace(value)
	}
	m := upnpDevice.FindStringSubmatch(headers["NT"])
	// A gateway or a program may announce the devices of others.
	if m == nil || headers["NTS"] != "ssdp:alive" || !describedBy(headers["LOCATION"], src) {
		return []inventory.Observation{o}, nil
	}
	s := inventory.Service{Type: inventory.UPnPPrefix + m[1], Instance: upnpInstance}
	if server := headers["SERVER"]; inventory.ValidText(server) {
		s.Properties = map[string]string{"server": server}
	}
	o.Services = []inventory.Service{s}
	return []inventory.Observation{o}, nil
}

func describedBy(location string, src netip.Addr) bool {
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	host, err := netip.ParseAddr(u.Hostname())
	return err == nil && host.WithZone("") == src
}
