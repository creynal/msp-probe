package identify

import (
	"encoding/binary"
	"io"
	"net/netip"

	"github.com/creynal/msp-probe/internal/inventory"
)

// rdpRequest is an X.224 connection request that offers TLS and NLA, without
// the name of a user.
var rdpRequest = []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}

// readRDP reads the security that the server chooses. The connection ends
// there: neither a TLS exchange nor a session begins.
func readRDP(conn io.ReadWriter, _ netip.Addr) ([]inventory.Attribute, error) {
	if _, err := conn.Write(rdpRequest); err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	if err := readFull(conn, head); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	if head[0] != 3 || n < 11 || n > 512 {
		return nil, errProtocol
	}
	body := make([]byte, n-4)
	if err := readFull(conn, body); err != nil {
		return nil, err
	}
	if body[1] != 0xd0 { // connection confirm
		return nil, errProtocol
	}
	security := "standard" // an old server does not negotiate
	if len(body) >= 15 {
		switch selected := binary.LittleEndian.Uint32(body[11:]); {
		case body[7] != 2: // refused the offer
			security = "refused"
		case selected == 1:
			security = "tls"
		case selected == 2:
			security = "nla"
		}
	}
	return known(attribute(inventory.AttrRDPSecurity, security, "rdp-negotiation")), nil
}
