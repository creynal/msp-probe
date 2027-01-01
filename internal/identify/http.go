package identify

import (
	"bufio"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/creynal/msp-probe/internal/inventory"
)

// userAgent tells the administrator of the device who connected.
const userAgent = "msp-probe-inventory"

var (
	pageTitle = regexp.MustCompile(`(?is)<title[^>]*>([^<]{1,500})</title`)
	authRealm = regexp.MustCompile(`(?i)\brealm="([^"]{1,500})"`)
)

// readHTTP asks for the home page. No redirect nor link is followed.
func readHTTP(conn io.ReadWriter, ip netip.Addr) ([]inventory.Attribute, error) {
	r, err := request(conn, "GET / HTTP/1.1\r\nHost: "+ip.String()+"\r\nUser-Agent: "+userAgent+"\r\nAccept: text/html, */*\r\nConnection: close\r\n\r\n", nil)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	title, realm := "", ""
	page, _ := io.ReadAll(r.Body) // the beginning is enough
	if m := pageTitle.FindSubmatch(page); m != nil {
		title = html.UnescapeString(string(m[1]))
	}
	if m := authRealm.FindStringSubmatch(r.Header.Get("WWW-Authenticate")); m != nil {
		realm = m[1]
	}
	return known(attribute(inventory.AttrHTTPServer, withoutSerial(r.Header.Get("Server")), "http-server"),
		attribute(inventory.AttrHTTPTitle, title, "http-title"),
		attribute(inventory.AttrHTTPRealm, realm, "http-realm")), nil
}

// withoutSerial drops the serial number that some printers give.
func withoutSerial(server string) string {
	var kept []string
	for part := range strings.SplitSeq(server, ";") {
		if !strings.Contains(strings.ToLower(part), "serial") {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, ";")
}

func request(conn io.ReadWriter, header string, body []byte) (*http.Response, error) {
	if _, err := conn.Write(append([]byte(header), body...)); err != nil {
		return nil, err
	}
	r, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		return r, nil
	}
	var network net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &network) {
		return nil, err
	}
	return nil, errProtocol
}

// has reports a program among those that a server names.
func has(server, program string) bool {
	return strings.Contains(strings.ToLower(server), program)
}
