package measure

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/creynal/msp-probe/internal/dnsquery"
)

// Causes are part of the stored results: never rename one.
const (
	// Not sent.
	CausePermission = "permission"
	CauseInterface  = "interface" // absent or not usable
	CauseNoRoute    = "no_route"
	CauseForbidden  = "forbidden" // destination refused by the configuration
	CauseLocal      = "local"     // any other local problem

	// Sent.
	CauseTimeout     = "timeout"
	CauseRefused     = "refused"
	CauseReset       = "reset"
	CauseUnreachable = "unreachable" // said by a router or by this host
	CauseResolution  = "resolution"  // the name of an HTTPS target
	CauseCertificate = "certificate"
	CauseTLS         = "tls"
	CauseProtocol    = "protocol"
	// Also "http_<status>", "nxdomain", "servfail" and "dns_error".
)

// Prober sends the probes through the network of the host.
type Prober struct {
	// Allow is checked for every destination, including the addresses that
	// an HTTPS name resolves to.
	Allow    func(link Link, ip netip.Addr) bool
	Roots    *x509.CertPool // nil: those of the system
	Resolver *net.Resolver  // nil: the one of the host
}

// failure carries the result through the error chain of net/http.
type failure struct{ Result }

func (f *failure) Error() string { return f.Cause }

func notSent(cause string) *failure { return &failure{Result{Outcome: NotSent, Cause: cause}} }

// Probe measures a link once. The context must have a deadline.
func (p *Prober) Probe(ctx context.Context, l Link) Result {
	var rtt time.Duration
	var err error
	switch l.Protocol {
	case ICMP:
		rtt, err = p.icmp(ctx, l)
	case DNS:
		rtt, err = p.dns(ctx, l)
	case HTTPS:
		rtt, err = p.https(ctx, l)
	default:
		err = notSent(CauseLocal)
	}
	if err != nil {
		return classify(err)
	}
	return Result{Outcome: Received, RTT: rtt}
}

// classify applies to errors raised after something was sent.
func classify(err error) Result {
	var known *failure
	if errors.As(err, &known) {
		return known.Result
	}
	var timeout net.Error
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return Result{Outcome: Expired, Cause: CauseTimeout}
	}
	var certificate *tls.CertificateVerificationError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	cause := CauseProtocol
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		cause = CauseRefused
	case errors.Is(err, syscall.ECONNRESET):
		cause = CauseReset
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		cause = CauseUnreachable
	case errors.As(err, &certificate):
		cause = CauseCertificate
	case errors.As(err, &alert), errors.As(err, &record), errors.Is(err, http.ErrSchemeMismatch):
		cause = CauseTLS
	}
	return Result{Outcome: Failed, Cause: cause}
}

// dial refuses to leave by another interface than the configured one: when
// a tunnel is down, its target must not be measured through the Internet.
func (p *Prober) dial(ctx context.Context, l Link, network string, ip netip.Addr, port uint16) (net.Conn, error) {
	if !p.Allow(l, ip) {
		return nil, notSent(CauseForbidden)
	}
	dialer := func(errorQueue bool) *net.Dialer {
		return &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			if e := c.Control(func(fd uintptr) { err = prepare(int(fd), l.Interface, ip.Is6(), errorQueue) }); e != nil {
				return e
			}
			return err
		}}
	}
	// Connecting UDP sends nothing and tells whether a route exists, which
	// a later error could not distinguish from an answer of the network.
	route, err := dialer(false).DialContext(ctx, "udp", netip.AddrPortFrom(ip, 9).String())
	if err != nil {
		return nil, local(err)
	}
	route.Close()
	if network == "tcp" {
		return dialer(false).DialContext(ctx, network, netip.AddrPortFrom(ip, port).String())
	}
	address := ip.String()
	if network == "udp" {
		address = netip.AddrPortFrom(ip, port).String()
	}
	conn, err := dialer(true).DialContext(ctx, network, address)
	if err != nil {
		return nil, local(err)
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, local(err)
	}
	return conn, nil
}

// interrupt ends the exchange with ctx. Closing the connection instead could
// win against its deadline, and hide a timeout behind another error.
func interrupt(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
}

func local(err error) *failure {
	switch {
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		return notSent(CausePermission)
	case errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ENETDOWN):
		return notSent(CauseInterface)
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL):
		return notSent(CauseNoRoute)
	}
	return notSent(CauseLocal)
}

func (p *Prober) icmp(ctx context.Context, l Link) (time.Duration, error) {
	ip, err := netip.ParseAddr(l.Target)
	if err != nil {
		return 0, notSent(CauseLocal)
	}
	network := "ip4:icmp"
	if ip.Is6() {
		network = "ip6:ipv6-icmp"
	}
	conn, err := p.dial(ctx, l, network, ip, 0)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	defer interrupt(ctx, conn)()
	return echo(conn, ip.Is6())
}

// echo sends one request on a raw socket connected to the target. The
// socket also receives the answers meant for other programs.
func echo(conn net.Conn, v6 bool) (time.Duration, error) {
	request := make([]byte, 8+32)
	crand.Read(request[4:]) // identifier, sequence and content
	request[0] = 8
	reply := byte(0)
	if v6 {
		request[0], reply = 128, 129 // the kernel fills in the checksum
	} else {
		binary.BigEndian.PutUint16(request[2:], checksum(request))
	}
	start := time.Now()
	if _, err := conn.Write(request); err != nil {
		return 0, local(err)
	}
	buffer := make([]byte, 1500)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return 0, err
		}
		rtt := time.Since(start)
		message := buffer[:n]
		if !v6 { // delivered with its IPv4 header
			if n < 20 || n < int(message[0]&15)*4 {
				continue
			}
			message = message[int(message[0]&15)*4:]
		}
		if len(message) == len(request) && message[0] == reply && message[1] == 0 && bytes.Equal(message[4:], request[4:]) {
			return rtt, nil
		}
	}
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 { // always an even length here
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func (p *Prober) dns(ctx context.Context, l Link) (time.Duration, error) {
	server, err := netip.ParseAddrPort(l.Target)
	if err != nil {
		return 0, notSent(CauseLocal)
	}
	conn, err := p.dial(ctx, l, "udp", server.Addr(), server.Port())
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	defer interrupt(ctx, conn)()
	start := time.Now()
	answer, sent, err := dnsquery.Exchange(conn, l.Query, dnsmessage.TypeA)
	rtt := time.Since(start)
	if err != nil && !sent {
		return 0, local(err)
	}
	if err != nil {
		return 0, err
	}
	// The question is configured to have an answer: any error counts.
	switch answer.RCode {
	case dnsmessage.RCodeSuccess:
		return rtt, nil
	case dnsmessage.RCodeNameError:
		return 0, &failure{Result{Outcome: Failed, Cause: "nxdomain"}}
	case dnsmessage.RCodeServerFailure:
		return 0, &failure{Result{Outcome: Failed, Cause: "servfail"}}
	}
	return 0, &failure{Result{Outcome: Failed, Cause: "dns_error"}}
}

// https measures a whole new request: name resolution, connection, TLS and
// headers of the answer. The content is not read.
func (p *Prober) https(ctx context.Context, l Link) (time.Duration, error) {
	transport := &http.Transport{
		Proxy:                  nil, // the path must be the one configured
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        &tls.Config{RootCAs: p.Roots, MinVersion: tls.VersionTLS12},
		// The context given by net/http has neither deadline nor end.
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			return p.dialName(ctx, l, address)
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, l.Target, nil)
	if err != nil || request.URL.Scheme != "https" {
		return 0, notSent(CauseLocal)
	}
	request.Header.Set("User-Agent", "probe")
	start := time.Now()
	response, err := client.Do(request)
	rtt := time.Since(start)
	if err != nil {
		return 0, err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 399 {
		return 0, &failure{Result{Outcome: Failed, Cause: fmt.Sprintf("http_%d", response.StatusCode)}}
	}
	return rtt, nil
}

// dialName uses the first address with a route, IPv4 first: trying the
// others would hide a failure.
func (p *Prober) dialName(ctx context.Context, l Link, address string) (net.Conn, error) {
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, notSent(CauseLocal)
	}
	port, err := net.DefaultResolver.LookupPort(ctx, "tcp", service)
	if err != nil {
		return nil, notSent(CauseLocal)
	}
	resolver := p.Resolver
	if resolver == nil {
		resolver = &net.Resolver{PreferGo: true}
	}
	// Half of the time at most, so that a silent resolver is recognized.
	deadline, _ := ctx.Deadline()
	lookup, cancel := context.WithTimeout(ctx, time.Until(deadline)/2)
	defer cancel()
	list, err := resolver.LookupNetIP(lookup, "ip", host)
	if err != nil {
		return nil, &failure{Result{Outcome: Failed, Cause: CauseResolution}}
	}
	for i := range list {
		list[i] = list[i].Unmap()
	}
	slices.SortStableFunc(list, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
	var first error
	for _, ip := range list {
		conn, err := p.dial(ctx, l, "tcp", ip, uint16(port))
		var skipped *failure
		if err == nil || !errors.As(err, &skipped) || skipped.Outcome != NotSent {
			return conn, err
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		first = &failure{Result{Outcome: Failed, Cause: CauseResolution}}
	}
	return nil, first
}
