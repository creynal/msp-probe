package collect

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	resolveEvery   = 30 * time.Second // looks for addresses not asked yet
	resolvePause   = 200 * time.Millisecond
	resolveRetry   = time.Hour // for one address
	resolveBackoff = 5 * time.Minute
	resolveGiveUp  = 3 // consecutive failures before the back-off

	dnsTimeout  = 2 * time.Second
	dnsAttempts = 2
)

// Resolver looks up the names of the observed addresses. A record may
// outlive the device it names, hence the low confidence.
type Resolver struct {
	Scope
	Every  time.Duration // before asking again about an address
	Known  func(ctx context.Context) ([]inventory.Location, error)
	Lookup func(ctx context.Context, ip netip.Addr) (name string, err error) // "" if none
	Now    func() time.Time
	Log    *slog.Logger
}

type question struct {
	segment, mac string
	ip           netip.Addr
}

// Run asks one question at a time until ctx ends.
func (r *Resolver) Run(ctx context.Context, sink Sink) {
	next := make(map[question]time.Time)
	var pausedUntil time.Time
	down := false
	repeat(ctx, resolveEvery, r.Log, "résolution DNS inverse", reporter(sink, health.ReverseDNS, health.Unreachable), func() error {
		if r.Now().Before(pausedUntil) {
			return errDNSDown // same cause: not reported again
		}
		answers, err := r.round(ctx, next, sink)
		if errors.Is(err, errDNSDown) {
			pausedUntil = r.Now().Add(resolveBackoff)
			down = true
		} else if answers > 0 {
			down = false
		}
		if err == nil && down {
			return errDNSDown // nothing was asked: the outage is not over
		}
		return err
	})
}

var errDNSDown = errors.New("serveur DNS sans réponse valide")

func (r *Resolver) round(ctx context.Context, next map[question]time.Time, sink Sink) (answers int, err error) {
	known, err := r.Known(ctx)
	if err != nil {
		return 0, err
	}
	now := r.Now()
	for q, at := range next {
		if !now.Before(at) {
			delete(next, q) // also forgets the addresses that are gone
		}
	}
	failures := 0
	for _, l := range known {
		q := question{l.Segment, l.MAC, l.IP}
		if _, asked := next[q]; asked || !r.allows(l.IP) || now.Sub(l.LastSeen) >= forgetAfter {
			continue
		}
		name, err := r.Lookup(ctx, l.IP)
		if ctx.Err() != nil {
			return answers, ctx.Err()
		}
		if err != nil {
			next[q] = r.Now().Add(resolveRetry)
			if failures++; failures == resolveGiveUp {
				return answers, errDNSDown
			}
			continue
		}
		failures = 0
		answers++
		next[q] = r.Now().Add(r.Every)
		if name != "" {
			sink.Emit(inventory.Observation{
				Source: "dns", Kind: inventory.Documentary, ObservedAt: r.Now().UTC(), Segment: l.Segment, MAC: l.MAC,
				Attributes: []inventory.Attribute{{Name: inventory.AttrName, Value: name, Confidence: inventory.Low, Rule: "dns-ptr"}},
			})
		}
		select {
		case <-ctx.Done():
			return answers, ctx.Err()
		case <-time.After(resolvePause):
		}
	}
	if failures > 0 && answers == 0 {
		return 0, errDNSDown // too few devices to reach the limit
	}
	return answers, nil
}

// DNSServer is the only server asked, over UDP.
type DNSServer netip.AddrPort

// Lookup returns the name of an address, or "" if the server knows none.
func (s DNSServer) Lookup(ctx context.Context, ip netip.Addr) (name string, err error) {
	for range dnsAttempts {
		if name, err = s.exchange(ctx, ip); err == nil || ctx.Err() != nil {
			break
		}
	}
	return name, err
}

func (s DNSServer) exchange(ctx context.Context, ip netip.Addr) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	name, err := dnsmessage.NewName(reverseName(ip))
	if err != nil {
		return "", err
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
	}
	packet, err := query.Pack()
	if err != nil {
		return "", err
	}
	// A connected socket only receives from the server.
	conn, err := new(net.Dialer).DialContext(ctx, "udp", netip.AddrPort(s).String())
	if err != nil {
		return "", err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if _, err := conn.Write(packet); err != nil {
		return "", err
	}
	buffer := make([]byte, 4096)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return "", err
		}
		var answer dnsmessage.Message
		if answer.Unpack(buffer[:n]) != nil || !answer.Response || answer.ID != query.ID ||
			len(answer.Questions) != 1 || !sameQuestion(answer.Questions[0], query.Questions[0]) {
			continue // not the expected answer, which may still come
		}
		switch answer.RCode {
		case dnsmessage.RCodeNameError:
			return "", nil
		case dnsmessage.RCodeSuccess:
			return pointer(answer.Answers), nil
		}
		return "", errors.New("DNS : refus du serveur")
	}
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$`)

// pointer returns the name if there is exactly one, and a plausible one.
func pointer(answers []dnsmessage.Resource) string {
	found := ""
	for _, a := range answers {
		if ptr, ok := a.Body.(*dnsmessage.PTRResource); ok {
			name := strings.TrimSuffix(ptr.PTR.String(), ".")
			if found != "" || !hostName.MatchString(name) {
				return ""
			}
			found = name
		}
	}
	return found
}

// reverseName returns the name under in-addr.arpa or ip6.arpa.
func reverseName(ip netip.Addr) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	bytes := ip.AsSlice()
	for i := len(bytes) - 1; i >= 0; i-- {
		if ip.Is4() {
			b.WriteString(strconv.Itoa(int(bytes[i])))
			b.WriteByte('.')
		} else {
			b.Write([]byte{digits[bytes[i]&15], '.', digits[bytes[i]>>4], '.'})
		}
	}
	if ip.Is4() {
		return b.String() + "in-addr.arpa."
	}
	return b.String() + "ip6.arpa."
}
