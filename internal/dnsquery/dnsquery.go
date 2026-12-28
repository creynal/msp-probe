// Package dnsquery asks one DNS question on an existing UDP connection.
package dnsquery

import (
	"math/rand/v2"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Exchange sends one question and returns the first message that answers it.
// The connection must only receive from the server, and carry a deadline.
// sent tells whether the question left.
func Exchange(conn net.Conn, name string, kind dnsmessage.Type) (answer dnsmessage.Message, sent bool, err error) {
	full, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return answer, false, err
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: full, Type: kind, Class: dnsmessage.ClassINET}},
	}
	packet, err := query.Pack()
	if err != nil {
		return answer, false, err
	}
	if _, err := conn.Write(packet); err != nil {
		return answer, false, err
	}
	buffer := make([]byte, 4096)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return answer, true, err
		}
		answer = dnsmessage.Message{}
		if answer.Unpack(buffer[:n]) == nil && answer.Response && answer.ID == query.ID &&
			len(answer.Questions) == 1 && same(answer.Questions[0], query.Questions[0]) {
			return answer, true, nil
		} // otherwise the expected answer may still come
	}
}

func same(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}
