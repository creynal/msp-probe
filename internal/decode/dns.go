package decode

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	dnsHeaderSize = 12
	// maxDNSRecords bounds the work caused by one message.
	maxDNSRecords = 256
	maxDNSName    = 255

	dnsTypeA    = 1
	dnsTypeTXT  = 16
	dnsTypeAAAA = 28
	dnsTypeSRV  = 33
	dnsClassIN  = 1
)

var errDNS = errors.New("DNS : message invalide")

// dnsName keeps labels apart: a DNS-SD instance name may contain dots.
type dnsName []string

func (n dnsName) key() string { return strings.ToLower(strings.Join(n, "\x00")) }

// dnsRecord holds the decoded data of a supported type.
type dnsRecord struct {
	name    dnsName
	kind    uint16
	address netip.Addr // A, AAAA
	target  dnsName    // SRV
	text    []string   // TXT
}

// parseDNSRecords returns the supported records of every section. Records
// being withdrawn (TTL 0) are left out.
func parseDNSRecords(b []byte) ([]dnsRecord, error) {
	if len(b) < dnsHeaderSize {
		return nil, errDNS
	}
	questions := int(binary.BigEndian.Uint16(b[4:]))
	count := 0
	for _, offset := range []int{6, 8, 10} {
		count += int(binary.BigEndian.Uint16(b[offset:]))
	}
	if questions+count > maxDNSRecords {
		return nil, errors.New("DNS : trop d'enregistrements")
	}
	offset := dnsHeaderSize
	var err error
	for range questions {
		if _, offset, err = parseDNSName(b, offset); err != nil {
			return nil, err
		}
		if offset += 4; offset > len(b) {
			return nil, errDNS
		}
	}
	var records []dnsRecord
	for range count {
		var r dnsRecord
		if r.name, offset, err = parseDNSName(b, offset); err != nil {
			return nil, err
		}
		if offset+10 > len(b) {
			return nil, errDNS
		}
		r.kind = binary.BigEndian.Uint16(b[offset:])
		class := binary.BigEndian.Uint16(b[offset+2:]) & 0x7fff // without the cache-flush bit
		ttl := binary.BigEndian.Uint32(b[offset+4:])
		start := offset + 10
		offset = start + int(binary.BigEndian.Uint16(b[offset+8:]))
		if offset > len(b) {
			return nil, errDNS
		}
		supported, err := r.parseData(b, start, offset)
		if err != nil {
			return nil, err
		}
		if supported && class == dnsClassIN && ttl > 0 {
			records = append(records, r)
		}
	}
	return records, nil
}

func (r *dnsRecord) parseData(b []byte, start, end int) (supported bool, err error) {
	data := b[start:end]
	switch r.kind {
	case dnsTypeA, dnsTypeAAAA:
		size := 4
		if r.kind == dnsTypeAAAA {
			size = 16
		}
		if len(data) != size {
			return false, errDNS
		}
		r.address, _ = netip.AddrFromSlice(data)
	case dnsTypeSRV:
		if len(data) < 7 {
			return false, errDNS
		}
		var next int
		if r.target, next, err = parseDNSName(b, start+6); err != nil {
			return false, err
		}
		if next != end {
			return false, errDNS
		}
	case dnsTypeTXT:
		for len(data) > 0 {
			size := 1 + int(data[0])
			if size > len(data) {
				return false, errDNS
			}
			r.text = append(r.text, string(data[1:size]))
			data = data[size:]
		}
	default:
		return false, nil
	}
	return true, nil
}

// parseDNSName returns a name and the offset that follows it. Compression
// pointers must go strictly backwards, so parsing always ends.
func parseDNSName(b []byte, offset int) (name dnsName, next int, err error) {
	size, limit := 1, offset
	next = -1
	for {
		if offset >= len(b) {
			return nil, 0, errDNS
		}
		length := int(b[offset])
		switch {
		case length == 0:
			if next < 0 {
				next = offset + 1
			}
			return name, next, nil
		case length < 64:
			end := offset + 1 + length
			if size += 1 + length; end > len(b) || size > maxDNSName {
				return nil, 0, errDNS
			}
			name = append(name, string(b[offset+1:end]))
			offset = end
		case length >= 0xc0:
			if offset+1 >= len(b) {
				return nil, 0, errDNS
			}
			target := (length&0x3f)<<8 | int(b[offset+1])
			if target >= limit {
				return nil, 0, errDNS
			}
			if next < 0 {
				next = offset + 2
			}
			offset, limit = target, target
		default:
			return nil, 0, errDNS
		}
	}
}
