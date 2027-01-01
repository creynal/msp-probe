package identify

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

// Tags of RFC 8010.
const (
	ippOperation = 0x01
	ippEnd       = 0x03
	ippPrinter   = 0x04
	ippText      = 0x41
	ippKeyword   = 0x44
	ippURI       = 0x45
	ippCharset   = 0x47
	ippLanguage  = 0x48
)

// readIPP asks a printer for its model. Nothing is printed nor changed.
func readIPP(conn io.ReadWriter, ip netip.Addr) ([]inventory.Attribute, error) {
	body := ippRequest(ip)
	r, err := request(conn, fmt.Sprintf("POST /ipp/print HTTP/1.1\r\nHost: %s:631\r\nUser-Agent: %s\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		ip, userAgent, len(body)), body)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, nil // it speaks HTTP, but tells nothing
	}
	data, _ := io.ReadAll(r.Body)
	values, err := ippValues(data)
	if err != nil {
		return nil, err
	}
	// CUPS answers for a printer that a computer shares.
	if values == nil || has(r.Header.Get("Server"), "cups") {
		return nil, nil
	}
	const rule = "ipp-printer"
	return known(attribute(inventory.AttrType, inventory.TypePrinter, rule),
		attribute(inventory.AttrModel, values["printer-make-and-model"], rule),
		attribute(inventory.AttrVendor, maker(values["printer-device-id"]), rule)), nil
}

func ippRequest(ip netip.Addr) []byte {
	b := []byte{1, 1, 0, 0x0b, 0, 0, 0, 1, ippOperation} // 1.1, Get-Printer-Attributes
	add := func(tag byte, name, value string) {
		b = append(binary.BigEndian.AppendUint16(append(b, tag), uint16(len(name))), name...)
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(value))), value...)
	}
	add(ippCharset, "attributes-charset", "utf-8")
	add(ippLanguage, "attributes-natural-language", "en")
	add(ippURI, "printer-uri", "ipp://"+ip.String()+"/ipp/print")
	add(ippKeyword, "requested-attributes", "printer-make-and-model")
	add(ippKeyword, "", "printer-device-id")
	return append(b, ippEnd)
}

// ippValues returns the first text of each attribute of the printer, nil if
// it refused the request.
func ippValues(data []byte) (map[string]string, error) {
	if len(data) < 9 || data[0] < 1 || data[0] > 2 {
		return nil, errProtocol
	}
	if binary.BigEndian.Uint16(data[2:]) >= 0x0100 {
		return nil, nil
	}
	field := func() (string, bool) {
		if len(data) < 2 {
			return "", false
		}
		n := int(binary.BigEndian.Uint16(data))
		if len(data) < 2+n {
			return "", false
		}
		text := string(data[2 : 2+n])
		data = data[2+n:]
		return text, true
	}
	data = data[8:]
	values := make(map[string]string)
	var group byte
	for len(data) > 0 {
		tag := data[0]
		data = data[1:]
		if tag == ippEnd {
			return values, nil
		}
		if tag < 0x10 {
			group = tag
			continue
		}
		name, ok1 := field()
		value, ok2 := field()
		if !ok1 || !ok2 {
			return nil, errProtocol
		}
		if group == ippPrinter && tag == ippText && name != "" {
			values[name] = value
		}
	}
	return nil, errProtocol // truncated
}

// maker reads an IEEE 1284 identifier, and leaves out the serial number that
// it may contain.
func maker(id string) string {
	for part := range strings.SplitSeq(id, ";") {
		key, value, _ := strings.Cut(part, ":")
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "MFG", "MANUFACTURER":
			return value
		}
	}
	return ""
}
