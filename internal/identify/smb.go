package identify

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"unicode/utf16"

	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	smbHeader       = 64
	smbNegotiate    = 0
	smbSessionSetup = 1
	smbMoreNeeded   = 0xc0000016 // STATUS_MORE_PROCESSING_REQUIRED

	ntlmNegotiate = 1
	ntlmChallenge = 2
	ntlmUnicode   = 0x00000001
	ntlmVersion   = 0x02000000
	// Unicode, target name, NTLM, always sign, extended security, version.
	ntlmFlags = 0x02088205
)

var ntlmSignature = []byte("NTLMSSP\x00")

// readSMB negotiates a version, then reads the challenge that the server
// sends before any authentication. The connection ends there: no account, not
// even an anonymous one, is ever presented.
func readSMB(conn io.ReadWriter, _ netip.Addr) ([]inventory.Attribute, error) {
	status, _, err := smbExchange(conn, smbNegotiate, 0, smbNegotiateBody())
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return nil, nil // it speaks SMB, but tells nothing
	}
	status, answer, err := smbExchange(conn, smbSessionSetup, 1, smbSetupBody())
	if err != nil {
		return nil, err
	}
	if status != smbMoreNeeded {
		return nil, nil
	}
	name, build, err := ntlmIdentity(answer)
	if err != nil {
		return nil, err
	}
	return known(attribute(inventory.AttrName, name, "smb-ntlm-challenge"),
		attribute(inventory.AttrSMBBuild, build, "smb-ntlm-challenge")), nil
}

func smbNegotiateBody() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b, 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1) // signing enabled
	copy(b[12:28], "msp-probe-ident.")      // identifier of the client
	for _, d := range dialects {
		b = binary.LittleEndian.AppendUint16(b, d)
	}
	return b
}

func smbSetupBody() []byte {
	token := make([]byte, 40)
	copy(token, ntlmSignature)
	binary.LittleEndian.PutUint32(token[8:], ntlmNegotiate)
	binary.LittleEndian.PutUint32(token[12:], ntlmFlags)
	token = spnego(token)
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b, 25)
	b[3] = 1 // signing enabled
	binary.LittleEndian.PutUint16(b[12:], smbHeader+24)
	binary.LittleEndian.PutUint16(b[14:], uint16(len(token)))
	return append(b, token...)
}

// spnego wraps the first NTLM message as RFC 4178 requires.
func spnego(token []byte) []byte {
	der := func(tag byte, parts ...[]byte) []byte { // always under 128 bytes
		content := bytes.Join(parts, nil)
		return append([]byte{tag, byte(len(content))}, content...)
	}
	ntlm := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	return der(0x60, []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02},
		der(0xa0, der(0x30, der(0xa0, der(0x30, ntlm)), der(0xa2, der(0x04, token)))))
}

// smbExchange sends one request and returns the status and body of its answer.
func smbExchange(conn io.ReadWriter, command uint16, id uint64, body []byte) (status uint32, answer []byte, err error) {
	request := make([]byte, 4+smbHeader, 4+smbHeader+len(body))
	binary.BigEndian.PutUint32(request, uint32(smbHeader+len(body)))
	h := request[4:]
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], smbHeader)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 1) // credits
	binary.LittleEndian.PutUint64(h[24:], id)
	if _, err := conn.Write(append(request, body...)); err != nil {
		return 0, nil, err
	}
	var length [4]byte
	if err := readFull(conn, length[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(length[:]) // the first byte is the type, 0
	if n < smbHeader || n > maxRead {
		return 0, nil, errProtocol
	}
	data := make([]byte, n)
	if err := readFull(conn, data); err != nil {
		return 0, nil, err
	}
	if !bytes.HasPrefix(data, []byte("\xfeSMB")) || binary.LittleEndian.Uint16(data[12:]) != command {
		return 0, nil, errProtocol
	}
	return binary.LittleEndian.Uint32(data[8:]), data[smbHeader:], nil
}

// readFull also refuses an answer cut short.
func readFull(r io.Reader, b []byte) error {
	_, err := io.ReadFull(r, b)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return errProtocol
	}
	return err
}

// ntlmIdentity reads the name of the machine and the version of Windows in a
// challenge. Samba gives no build. The name of the domain is left out.
func ntlmIdentity(data []byte) (name, build string, err error) {
	start := bytes.Index(data, ntlmSignature)
	if start < 0 {
		return "", "", errProtocol
	}
	data = data[start:]
	if len(data) < 48 || binary.LittleEndian.Uint32(data[8:]) != ntlmChallenge {
		return "", "", errProtocol
	}
	flags := binary.LittleEndian.Uint32(data[20:])
	if flags&ntlmVersion != 0 && len(data) >= 56 {
		if n := binary.LittleEndian.Uint16(data[50:]); n != 0 {
			build = fmt.Sprintf("%d.%d.%d", data[48], data[49], n)
		}
	}
	size, offset := int(binary.LittleEndian.Uint16(data[40:])), int(binary.LittleEndian.Uint32(data[44:]))
	if size == 0 {
		return "", build, nil
	}
	if offset > len(data) || size > len(data)-offset {
		return "", "", errProtocol
	}
	for info := data[offset : offset+size]; len(info) >= 4; {
		id, n := binary.LittleEndian.Uint16(info), int(binary.LittleEndian.Uint16(info[2:]))
		if id == 0 || n > len(info)-4 {
			break
		}
		if id == 1 && flags&ntlmUnicode != 0 { // NetBIOS name of the machine
			var text []uint16
			for i := 4; i+1 < 4+n; i += 2 {
				text = append(text, binary.LittleEndian.Uint16(info[i:]))
			}
			name = string(utf16.Decode(text))
		}
		info = info[4+n:]
	}
	return name, build, nil
}
