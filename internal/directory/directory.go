package directory

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/dnsquery"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	startDelay = 30 * time.Second // a service restarting in a loop does not ask
	matchEvery = time.Minute

	firstRetry = 5 * time.Minute
	lastRetry  = time.Hour
	// A refused account is not tried again, or the domain could lock it,
	// until the files change. The account may also be repaired on its side.
	deniedRetry = 24 * time.Hour

	recentUse = 24 * time.Hour   // a silent device may have lost its address
	recheck   = 6 * time.Hour    // of a confirmed match
	doubt     = 30 * time.Minute // before asking again about a refused match
	askPause  = 100 * time.Millisecond
	emitPause = 10 * time.Millisecond // the queue of the listener is short

	dnsTimeout = 2 * time.Second
	maxNetBIOS = 15 // a longer name is announced cut
)

// Collector reports the computers of the domain and recognizes those seen
// on the LAN.
type Collector struct {
	Access
	Every   time.Duration
	Known   func(ctx context.Context) ([]inventory.Location, error)
	Resolve func(ctx context.Context, name string, ipv6 bool) ([]netip.Addr, error) // none if unknown
	Now     func() time.Time
	Log     *slog.Logger

	query func(ctx context.Context, c credentials) ([]Computer, error) // by default, the directory itself
}

type card struct{ segment, mac string }

type match struct {
	guid      string
	confirmed bool
	next      time.Time // not asked again before
}

type run struct {
	*Collector
	sink      collect.Sink
	computers []Computer // latest known
	fresh     []Computer // from the last reading, even incomplete
	matches   map[card]match

	due      time.Time
	retry    time.Duration
	refused  [32]byte // digest of the refused credentials
	refusal  time.Time
	readErr  error
	matchErr error
	reported string
}

// Run reads the directory periodically until ctx ends, and compares it with
// the devices seen on the LAN every minute.
func (c *Collector) Run(ctx context.Context, sink collect.Sink) {
	own := *c
	r := run{Collector: &own, sink: sink, matches: make(map[card]match), retry: firstRetry}
	if r.query == nil {
		r.query = c.read
	}
	timer := time.NewTimer(startDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		read := r.refresh(ctx)
		r.matchErr = r.match(ctx)
		if ctx.Err() != nil {
			return
		}
		r.report(read)
		if read {
			r.publish(ctx)
		}
		timer.Reset(matchEvery)
	}
}

// refresh reads the directory when it is time to, and tells whether it did.
func (r *run) refresh(ctx context.Context) bool {
	now := r.Now()
	if wait := r.due.Sub(now); wait > 0 && wait <= max(r.Every, lastRetry) { // else the clock went back
		return false
	}
	c, err := r.load()
	if err == nil && c.digest == r.refused && now.Sub(r.refusal).Abs() < deniedRetry {
		r.due = now.Add(firstRetry) // only looks at the files again
		return false
	}
	var list []Computer
	if err == nil {
		list, err = r.query(ctx, c)
	}
	if ctx.Err() != nil {
		return false
	}
	r.readErr, r.refused = err, [32]byte{}
	r.fresh = list
	if len(list) > 0 {
		r.computers = list // an outage does not forget the previous ones
	}
	if err == nil {
		r.retry = firstRetry
		r.due = now.Add(r.Every)
		return true
	}
	f, _ := errors.AsType[failure](err)
	switch {
	case f.state == health.Denied:
		if c.password != "" {
			r.refused, r.refusal = c.digest, now
		}
		r.due = now.Add(firstRetry)
	case f.state == health.Partial:
		r.due = now.Add(r.Every)
	default:
		r.due = now.Add(r.retry)
		r.retry = min(2*r.retry, lastRetry)
	}
	return true
}

func (r *run) report(read bool) {
	err := r.readErr
	if r.computers == nil && err == nil {
		return // nothing asked yet
	}
	state := health.Partial
	if f, ok := errors.AsType[failure](err); ok {
		state = f.state
	}
	if err == nil {
		err = r.matchErr
	}
	text := ""
	if err != nil {
		text = err.Error()
	}
	if !read && text == r.reported {
		return
	}
	r.sink.Report(health.Directory, state, err)
	if text == r.reported {
		return
	}
	if err != nil {
		r.Log.Warn("directory read incomplete", "cause", text)
	} else {
		r.Log.Info("directory read restored")
	}
	r.reported = text
}

// publish hands over every computer. None is present on that account.
func (r *run) publish(ctx context.Context) {
	at := r.Now().UTC()
	for _, c := range r.fresh {
		r.sink.Emit(c.observation(at))
		select {
		case <-ctx.Done():
			return
		case <-time.After(emitPause):
		}
	}
}

func (c Computer) observation(at time.Time) inventory.Observation {
	o := inventory.Observation{Source: inventory.SourceDirectory, Kind: inventory.Documentary, ObservedAt: at,
		ExternalIDs: []inventory.ExternalID{{Kind: inventory.IDDirectory, Value: c.GUID}}}
	add := func(name, value string) {
		if inventory.ValidText(value) {
			o.Attributes = append(o.Attributes, inventory.Attribute{Name: name, Value: value, Confidence: inventory.High, Rule: "ldap-computer"})
		}
	}
	add(inventory.AttrName, c.Name)
	add(inventory.AttrOS, c.OS)
	add(inventory.AttrOSVersion, c.OSVersion)
	if c.Controller {
		add(inventory.AttrRole, inventory.RoleDomainController)
	}
	return o
}

// match links a computer to a device seen on the LAN when two independent
// sources agree: the device announced that name by itself, and the DNS of
// the domain gives the address that the device uses. Neither the name nor
// the address would be enough.
func (r *run) match(ctx context.Context) error {
	if len(r.computers) == 0 {
		return nil
	}
	known, err := r.Known(ctx)
	if err != nil {
		return err
	}
	byName := make(map[string][]Computer)
	for _, c := range r.computers {
		label := shortName(c.Name)
		byName[label] = append(byName[label], c)
		if len(label) > maxNetBIOS {
			byName[label[:maxNetBIOS]] = append(byName[label[:maxNetBIOS]], c)
		}
	}
	now := r.Now()
	addresses := make(map[card][]netip.Addr)
	var order []card
	holders := make(map[card]inventory.Location)
	for _, l := range known {
		if l.Name == "" || now.Sub(l.LastSeen) >= recentUse {
			continue
		}
		k := card{l.Segment, l.MAC}
		if addresses[k] == nil {
			order = append(order, k)
		}
		addresses[k] = append(addresses[k], l.IP)
		holders[k] = l
	}
	for k := range r.matches {
		if addresses[k] == nil {
			delete(r.matches, k)
		}
	}
	for _, k := range order {
		candidates := byName[shortName(holders[k].Name)]
		if len(candidates) != 1 {
			continue // unknown, or the same name in several domains
		}
		c := candidates[0]
		if h := holders[k]; h.Account != "" && h.Account != c.GUID && !h.NameAt.After(h.AccountAt) {
			continue // said before the current holder of a shared card came
		}
		if m := r.matches[k]; m.guid == c.GUID && now.Before(m.next) {
			continue
		}
		found, err := r.confirm(ctx, c.Name, addresses[k])
		if err != nil {
			return failure{health.Partial, health.CauseResolution, "domain DNS: " + err.Error()}
		}
		if !found {
			r.matches[k] = match{guid: c.GUID, next: now.Add(doubt)}
			continue
		}
		r.matches[k] = match{guid: c.GUID, confirmed: true, next: now.Add(recheck)}
		// The reading, not this link, dates what the directory says.
		o := c.observation(r.Now().UTC())
		o.Segment, o.MAC, o.Attributes = k.segment, k.mac, nil
		r.sink.Emit(o)
	}
	return nil
}

func (r *run) confirm(ctx context.Context, name string, used []netip.Addr) (bool, error) {
	for _, ipv6 := range []bool{false, true} {
		if !slices.ContainsFunc(used, func(ip netip.Addr) bool { return ip.Is6() == ipv6 && !ip.IsLinkLocalUnicast() }) {
			continue
		}
		answers, err := r.Resolve(ctx, name, ipv6)
		if err != nil {
			return false, err
		}
		if slices.ContainsFunc(answers, func(ip netip.Addr) bool { return slices.Contains(used, ip) }) {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(askPause):
		}
	}
	return false, nil
}

func shortName(name string) string {
	label, _, _ := strings.Cut(strings.ToLower(name), ".")
	return label
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$`)

// DNSServer is the only server asked, over UDP.
type DNSServer netip.AddrPort

// Resolve returns the addresses of a name.
func (s DNSServer) Resolve(ctx context.Context, name string, ipv6 bool) (list []netip.Addr, err error) {
	for range 2 {
		if list, err = s.exchange(ctx, name, ipv6); err == nil || ctx.Err() != nil {
			break
		}
	}
	return list, err
}

func (s DNSServer) exchange(ctx context.Context, name string, ipv6 bool) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "udp", netip.AddrPort(s).String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	kind := dnsmessage.TypeA
	if ipv6 {
		kind = dnsmessage.TypeAAAA
	}
	answer, _, err := dnsquery.Exchange(conn, name, kind)
	if err != nil {
		return nil, errors.New("no answer")
	}
	if answer.RCode != dnsmessage.RCodeSuccess && answer.RCode != dnsmessage.RCodeNameError {
		return nil, errors.New("refused by the server")
	}
	var list []netip.Addr
	for _, a := range answer.Answers {
		switch body := a.Body.(type) {
		case *dnsmessage.AResource:
			list = append(list, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			list = append(list, netip.AddrFrom16(body.AAAA))
		}
	}
	return list, nil
}
