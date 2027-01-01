// Package identify asks the devices that the other methods leave unknown, or
// incomplete, what their usual services say of themselves. It opens few
// connections, at a steady pace, and never authenticates.
package identify

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	// startDelay keeps a service that restarts in a loop from sending.
	startDelay = 30 * time.Second
	// roundEvery is also the shortest time between two services of a device.
	roundEvery = 10 * time.Minute
	// settle separates two connections. It is longer than the time that the
	// observations take to be saved, so that an address that moved to another
	// device during the exchange is noticed.
	settle = 12 * time.Second

	connectTimeout  = 3 * time.Second
	exchangeTimeout = 5 * time.Second
	maxRead         = 16 << 10 // per connection
)

// Outcomes of a contact.
const (
	answered    = "answered"
	closed      = "closed" // nothing listens there
	silent      = "silent"
	invalid     = "invalid"     // not the expected protocol
	moved       = "moved"       // the address changed hands: answer ignored
	failed      = "failed"      // problem of this machine
	interrupted = "interrupted" // by the end of the service
)

// protocol reads what a service says of itself, on one connection that the
// caller bounds in time and size.
type protocol struct {
	port uint16
	read func(conn io.ReadWriter, ip netip.Addr) ([]inventory.Attribute, error)
}

var protocols = map[string]protocol{
	"ssh":  {22, readSSH},
	"ipp":  {631, readIPP},
	"http": {80, readHTTP},
	"smb":  {445, readSMB},
	"rdp":  {3389, readRDP},
}

// Candidate is a device and when each of its services was last contacted.
type Candidate struct {
	inventory.Device
	Attempts map[string]time.Time
}

// Collector contacts one service at a time.
type Collector struct {
	collect.Scope
	Protocols   []string      // allowed ones
	After       time.Duration // observation by the other methods first
	Every       time.Duration // before contacting the same service again
	RecentAfter time.Duration
	Active      func(time.Time) bool // nil: always

	Load      func(ctx context.Context) ([]Candidate, error)
	Holds     func(ctx context.Context, segment, mac string, ip netip.Addr) (bool, error)
	Addresses func(name string) ([]netip.Prefix, error)
	Dial      func(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error)
	Now       func() time.Time
	Log       *slog.Logger
}

// Dial opens an ordinary connection from the given local address.
func Dial(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0)), KeepAlive: -1}
	return d.DialContext(ctx, "tcp4", target.String())
}

type service struct{ mac, protocol string }

type run struct {
	*Collector
	sink collect.Sink
	// attempts of this run, in case the database cannot be written.
	attempts map[service]time.Time
}

// Run contacts the devices until ctx ends.
func (c *Collector) Run(ctx context.Context, sink collect.Sink) {
	r := run{Collector: c, sink: sink, attempts: make(map[service]time.Time)}
	reported := ""
	for delay := startDelay; pause(ctx, delay); delay = roundEvery {
		err := errOutside
		if r.active() {
			err = r.round(ctx)
		}
		if ctx.Err() != nil {
			return
		}
		state := health.Partial
		if errors.Is(err, errOutside) {
			state = health.Disabled
		}
		sink.Report(health.Identification, state, err)
		if err == nil || state == health.Disabled {
			reported = ""
		} else if err.Error() != reported {
			reported = err.Error()
			c.Log.Warn("identification incomplete", "cause", reported)
		}
	}
}

var errOutside = health.Fault(health.CauseSchedule, "outside its hours")

func (r *run) active() bool { return r.Active == nil || r.Active(r.Now()) }

// pause returns false once ctx is over.
func pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// round contacts at most one service of each device.
func (r *run) round(ctx context.Context) error {
	candidates, err := r.Load(ctx)
	if err != nil {
		return err
	}
	for s, at := range r.attempts {
		if r.Now().Sub(at).Abs() >= r.Every {
			delete(r.attempts, s)
		}
	}
	own := make(map[string][]netip.Prefix)
	var errs []error
	for _, name := range r.Interfaces {
		if own[name], err = r.Addresses(name); err != nil {
			errs = append(errs, err)
		}
	}
	contacts, answers := 0, 0
	for _, c := range candidates {
		t, ok := r.target(c, own)
		if !ok {
			continue
		}
		if !r.active() {
			return errOutside
		}
		if ok, err := r.Holds(ctx, t.segment, t.mac, t.ip); err != nil {
			return err
		} else if !ok {
			continue
		}
		outcome, err := r.contact(ctx, t)
		contacts++
		if outcome == answered {
			answers++
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			errs = append(errs, err)
			break // this machine has a problem: the next ones would fail too
		}
	}
	if contacts > 0 {
		r.Log.Info("identification", "connections", contacts, "answers", answers)
	}
	return errors.Join(errs...)
}

type target struct {
	segment, mac string
	ip, source   netip.Addr
	protocol     string
}

// target chooses the address and the service to contact, if any. Everything
// is checked here, just before the connection.
func (r *run) target(c Candidate, own map[string][]netip.Prefix) (target, bool) {
	now := r.Now()
	recent := func(at time.Time) bool { return now.Sub(at).Abs() < r.RecentAfter }
	if c.State != inventory.StateRecent || c.FirstSeen == nil || now.Sub(*c.FirstSeen) < r.After || !incomplete(c.Device) {
		return target{}, false
	}
	var t target
	var last time.Time
	for _, a := range c.Addresses {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil || a.Reassigned || a.Conflict || !recent(a.LastSeen) || !a.LastSeen.After(last) || !slices.Contains(r.Interfaces, a.Segment) {
			continue
		}
		if source, ok := r.Source(ip, own[a.Segment]); ok {
			t.segment, t.ip, t.source, last = a.Segment, ip, source, a.LastSeen
		}
	}
	last = time.Time{}
	for _, i := range c.Interfaces {
		if !i.Shared && (i.Segment == "" || i.Segment == t.segment) && i.LastSeen.After(last) {
			t.mac, last = i.MAC, i.LastSeen
		}
	}
	if !t.ip.IsValid() || t.mac == "" {
		return target{}, false
	}
	t.protocol = r.next(c, t.mac)
	return t, t.protocol != ""
}

// next returns the first service that is due, or "".
func (r *run) next(c Candidate, mac string) string {
	now := r.Now()
	chosen := ""
	for _, name := range r.Protocols {
		for _, at := range []time.Time{c.Attempts[name], r.attempts[service{mac, name}]} {
			if now.Sub(at).Abs() < roundEvery {
				return "" // another service was just contacted
			}
		}
	}
	for _, name := range order(c.Device) {
		// A date in the future comes from a wrong clock: it must not last.
		due := func(at time.Time) bool { return now.Sub(at).Abs() >= r.Every }
		if chosen == "" && slices.Contains(r.Protocols, name) && due(c.Attempts[name]) && due(r.attempts[service{mac, name}]) {
			chosen = name
		}
	}
	return chosen
}

// incomplete tells whether a service could teach something. Phones, tablets
// and the other Apple devices offer none of them.
func incomplete(d inventory.Device) bool {
	if d.Attributes[inventory.AttrVendor].Value == "Apple" {
		return false
	}
	switch d.Type {
	case inventory.TypeUnknown:
		return true
	case inventory.TypeSmartphone, inventory.TypeTablet:
		return false
	case inventory.TypeWorkstation, inventory.TypeServer:
		return d.Attributes[inventory.AttrOS].Value == ""
	}
	return d.Attributes[inventory.AttrModel].Value == ""
}

// order lists the services worth contacting, the most likely first.
func order(d inventory.Device) []string {
	if strings.HasPrefix(d.Attributes[inventory.AttrOS].Value, "Windows") {
		return []string{"smb", "rdp"}
	}
	switch d.Type {
	case inventory.TypeUnknown:
		return []string{"ssh", "ipp", "http", "smb", "rdp"}
	case inventory.TypePrinter:
		return []string{"ipp", "http"}
	case inventory.TypeWorkstation, inventory.TypeServer:
		return []string{"ssh", "smb", "rdp"}
	}
	return []string{"http", "ssh"}
}

// contact opens one connection and emits the result. An error is a problem of
// this machine, not of the device.
func (r *run) contact(ctx context.Context, t target) (outcome string, err error) {
	at := r.Now().UTC()
	r.attempts[service{t.mac, t.protocol}] = at
	attributes, err := r.exchange(ctx, t)
	outcome = outcomeOf(err)
	kept := true
	if pause(ctx, settle) {
		var failure error
		if kept, failure = r.Holds(ctx, t.segment, t.mac, t.ip); failure != nil {
			kept = false
		}
	}
	switch {
	case ctx.Err() != nil:
		outcome = interrupted // the answer could not be checked
	case !kept:
		outcome = moved
	}
	o := inventory.Observation{Source: t.protocol, Kind: inventory.Documentary, ObservedAt: at, Segment: t.segment, MAC: t.mac,
		Attempt: inventory.Attempt{Protocol: t.protocol, Outcome: outcome}}
	if outcome == answered {
		o.Attributes = attributes
	}
	r.sink.Emit(o) // even when interrupted: the device was contacted
	if outcome != failed {
		return outcome, nil
	}
	return outcome, health.Fault(health.NetworkCode(err), "connection impossible from this machine")
}

func (r *run) exchange(ctx context.Context, t target) ([]inventory.Attribute, error) {
	p := protocols[t.protocol]
	dialing, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	conn, err := r.Dial(dialing, t.source, netip.AddrPortFrom(t.ip, p.port))
	if err != nil {
		return nil, &dialError{err}
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if err := conn.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return nil, err
	}
	list, err := p.read(&bounded{conn, maxRead}, t.ip)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(a inventory.Attribute) bool { return !inventory.ValidText(a.Value) }), nil
}

type dialError struct{ error }

func (e *dialError) Unwrap() error { return e.error }

func outcomeOf(err error) string {
	var dial *dialError
	var timeout net.Error
	switch {
	case err == nil:
		return answered
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET):
		return closed
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.EHOSTUNREACH),
		errors.As(err, &timeout) && timeout.Timeout():
		return silent
	case errors.As(err, &dial):
		return failed
	}
	return invalid
}

// bounded ends the reading of an endless answer.
type bounded struct {
	net.Conn
	left int
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	n, err := b.Conn.Read(p[:min(len(p), b.left)])
	b.left -= n
	return n, err
}

var errProtocol = errors.New("unexpected answer")

// maxText keeps the values short.
const maxText = 120

// clean makes an untrusted text printable, on one line and short.
func clean(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > maxText {
		text = strings.TrimSpace(strings.ToValidUTF8(text[:maxText], ""))
	}
	return text
}

// known returns the attributes that have a value.
func known(list ...inventory.Attribute) []inventory.Attribute {
	return slices.DeleteFunc(list, func(a inventory.Attribute) bool { return a.Value == "" })
}

func attribute(name, value, rule string) inventory.Attribute {
	return inventory.Attribute{Name: name, Value: clean(value), Confidence: inventory.Medium, Rule: rule}
}
