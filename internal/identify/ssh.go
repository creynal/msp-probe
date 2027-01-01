package identify

import (
	"bufio"
	"io"
	"net/netip"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

// sshName tells the administrator of the device who connected.
const sshName = "SSH-2.0-msp_probe_inventory\r\n"

// readSSH reads the identification line, and gives ours in return. There is
// neither a key exchange nor an authentication.
func readSSH(conn io.ReadWriter, _ netip.Addr) ([]inventory.Attribute, error) {
	r := bufio.NewReaderSize(conn, 1024)
	for range 20 { // a server may send other lines before
		line, err := r.ReadSlice('\n')
		if err != nil {
			if err == bufio.ErrBufferFull || err == io.EOF {
				err = errProtocol
			}
			return nil, err
		}
		if text := strings.TrimRight(string(line), "\r\n"); strings.HasPrefix(text, "SSH-") {
			io.WriteString(conn, sshName)
			return known(attribute(inventory.AttrSSHBanner, text, "ssh-identification")), nil
		}
	}
	return nil, errProtocol
}
