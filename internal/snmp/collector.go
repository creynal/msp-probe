package snmp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/measure"
)

const (
	parallel      = 4
	startDelay    = 10 * time.Second
	startGap      = time.Second // between two devices
	deniedRetry   = 24 * time.Hour
	silentRetry   = time.Hour // for a device that never answered
	bootRetry     = time.Hour // for an account that worked: a starting device may refuse it
	identifyEvery = 6 * time.Hour
	tablesEvery   = 30 * time.Minute
	emitPause     = 10 * time.Millisecond // the queue of the listener is short
	maxPorts      = 256                   // in a sample
)

// Collector reads the targets periodically, a few at a time.
type Collector struct {
	Targets []Target
	// Known lists the current addresses of the devices seen on the LAN.
	Known func(ctx context.Context) ([]inventory.Location, error)
	// Local tells whether an address belongs to a segment being listened to.
	Local       func(t Target) bool
	RecentAfter time.Duration
	Excluded    func(ip netip.Addr) bool
	Host        []string // addresses of the cards of this machine
	Now         func() time.Time
	Log         *slog.Logger
	// Last gives the last answer of each target saved by a previous run.
	// Optional.
	Last func(ctx context.Context) (map[string]measure.Sample, error)

	queryTables func(ctx context.Context, t Target, c credentials, ports []port) (*tables, error)

	mu       sync.Mutex
	switches map[string][]string // addresses of each managed switch

	query func(ctx context.Context, t Target, c credentials) (*reading, error) // for tests
}

// device is the memory kept about a target. Only one reading at a time
// uses it.
type device struct {
	Target
	due      time.Time
	busy     bool
	previous *reading
	last     *measure.Sample // from a previous run, only tells a restart
	answered bool            // at least once
	silent   int             // failures in a row before that
	accepted credentials     // the last ones that worked, digest only
	refused  credentials
	refusal  time.Time
	mac      string
	segment  string
	located  int // attempts to find the device on the LAN
	identify time.Time
	tables   time.Time // when to read them again
	tableErr error
	rounds   int
	mentions map[string]mention // by address, of the last tables
	reported string
}

// mention is what was last recorded about a device found in the tables.
type mention struct {
	text string
	at   time.Time
}

// Run reads the devices until ctx ends.
func (c *Collector) Run(ctx context.Context, sink collect.Sink) {
	c = &Collector{Targets: c.Targets, Known: c.Known, Local: c.Local, RecentAfter: c.RecentAfter, Excluded: c.Excluded, Host: c.Host,
		Now: c.Now, Log: c.Log, Last: c.Last, query: c.query, queryTables: c.queryTables, switches: make(map[string][]string)}
	if c.queryTables == nil {
		c.queryTables = func(ctx context.Context, t Target, secrets credentials, ports []port) (*tables, error) {
			return t.readTables(ctx, secrets, ports)
		}
	}
	if c.query == nil {
		c.query = func(ctx context.Context, t Target, secrets credentials) (*reading, error) {
			return t.read(ctx, secrets, c.Now)
		}
	}
	devices := make([]*device, len(c.Targets))
	for i, t := range c.Targets {
		devices[i] = &device{Target: t, due: c.Now().Add(startDelay + time.Duration(i)*startGap)}
	}
	c.recall(ctx, devices)
	var workers sync.WaitGroup
	defer workers.Wait()
	done := make(chan *device, parallel)
	running := 0
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		now := c.Now()
		wait := time.Hour
		for running < parallel {
			var next *device
			for _, d := range devices {
				if !d.busy && (next == nil || d.due.Before(next.due)) {
					next = d
				}
			}
			if next == nil {
				break
			}
			if w := next.due.Sub(now); w > 0 && w <= max(next.Every, silentRetry) { // else the clock went back
				wait = min(wait, w)
				break
			}
			next.busy = true
			running++
			workers.Go(func() {
				c.visit(ctx, next, sink)
				done <- next // never blocks: there is room for every worker
			})
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case d := <-done:
			d.busy = false
			running--
		case <-timer.C:
		}
	}
}

// recall finds what the devices answered before this run.
func (c *Collector) recall(ctx context.Context, devices []*device) {
	if c.Last == nil {
		return
	}
	last, err := c.Last(ctx)
	if err != nil {
		if ctx.Err() == nil {
			c.Log.Warn("previous SNMP answers unavailable", "cause", err)
		}
		return
	}
	for _, d := range devices {
		// The name may have been given to another device since.
		if s, ok := last[d.Name]; ok && s.Address == d.Address.Addr().String() {
			d.last = &s
		}
	}
}

func (c *Collector) visit(ctx context.Context, d *device, sink collect.Sink) {
	now := c.Now()
	d.due = now.Add(d.Every)
	secrets, err := d.load()
	pause := deniedRetry
	if d.accepted.digest == secrets.digest {
		pause = bootRetry
	}
	if err == nil && d.refused.digest == secrets.digest && now.Sub(d.refusal).Abs() < pause {
		return // the same account would be refused again
	}
	d.refused = credentials{}
	var r *reading
	if err == nil {
		r, err = c.query(ctx, d.Target, secrets)
	}
	if ctx.Err() != nil {
		return
	}
	f, _ := errors.AsType[failure](err)
	switch {
	case r != nil:
		d.answered, d.accepted = true, credentials{digest: secrets.digest}
	case f.final:
		d.refused, d.refusal = credentials{digest: secrets.digest}, now
	case !d.answered:
		// A wrong community and a wrong address look the same: silence.
		d.silent++
		d.due = now.Add(max(d.Every, min(d.Every<<min(d.silent, 6), silentRetry)))
	}
	if r != nil && r.listed {
		c.identify(ctx, d, r, sink)
	}
	sink.Sample(d.sample(now, r, f.code))
	if r != nil {
		if r.listed {
			d.previous = r // else the next one is compared with an older one
		}
		if err == nil && len(r.missing) > 0 {
			err = failure{health.Partial, health.CauseIncomplete, "missing objects: " + strings.Join(r.missing, ", "), false}
		} else if err == nil && r.truncated {
			err = failure{health.Partial, health.CauseLimit, "more than " + strconv.Itoa(maxInterfaces) + " interfaces, the others are ignored", false}
		}
		if d.Tables && r.listed {
			c.readTables(ctx, d, r, secrets, sink)
			if err == nil {
				err = d.tableErr
			}
		}
		f, _ = errors.AsType[failure](err)
	}
	if ctx.Err() != nil {
		return
	}
	c.report(d, f, err, sink)
}

func (c *Collector) report(d *device, f failure, err error, sink collect.Sink) {
	sink.Report(health.SNMPPrefix+d.Name, f.state, err)
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text == d.reported {
		return
	}
	if err != nil {
		c.Log.Warn("SNMP read incomplete", "target", d.Name, "cause", text)
	} else {
		c.Log.Info("SNMP read restored", "target", d.Name)
	}
	d.reported = text
}

// readTables reads what the device knows of the others, less often.
func (c *Collector) readTables(ctx context.Context, d *device, r *reading, secrets credentials, sink collect.Sink) {
	own := r.cards()
	c.mu.Lock()
	delete(c.switches, d.Name)
	if r.bridge != "" {
		c.switches[d.Name] = slices.Collect(maps.Keys(own))
	}
	switches := make(map[string]bool)
	for name, cards := range c.switches {
		for _, mac := range cards {
			switches[mac] = name != d.Name
		}
	}
	c.mu.Unlock()
	if wait := d.tables.Sub(r.at); wait > 0 && wait <= tablesEvery {
		return
	}
	// All the switches must be known to tell which ports lead to them: wait
	// for the second reading.
	if d.rounds++; d.rounds == 1 {
		return
	}
	known, err := c.Known(ctx)
	if err != nil {
		return // the next reading tries again
	}
	d.tables = r.at.Add(tablesEvery)
	segments := make(map[string]string)
	for _, l := range known {
		if segment, seen := segments[l.MAC]; seen && segment != l.Segment {
			l.Segment = "" // on several segments: which one is meant is unknown
		}
		segments[l.MAC] = l.Segment
	}
	for _, mac := range c.Host {
		own[mac] = true
	}
	t, err := c.queryTables(ctx, d.Target, secrets, r.ports)
	if ctx.Err() != nil {
		return
	}
	d.tableErr = err
	if t == nil {
		return
	}
	before := d.mentions
	d.mentions = make(map[string]mention)
	for _, o := range t.describe(r.at, surroundings{target: d.Name, ports: r.ports, own: own, switches: switches, segments: segments, excluded: c.Excluded}) {
		// Most entries never change: writing them each time wears the card.
		m := mention{fmt.Sprint(o.Segment, o.Attributes), r.at}
		if old := before[o.MAC]; old.text == m.text && r.at.Sub(old.at).Abs() < identifyEvery {
			d.mentions[o.MAC] = old
			continue
		}
		d.mentions[o.MAC] = m
		sink.Emit(o)
		select {
		case <-ctx.Done():
			return
		case <-time.After(emitPause):
		}
	}
}

// cards lists the addresses of the device itself.
func (r *reading) cards() map[string]bool {
	own := make(map[string]bool)
	for _, p := range r.ports {
		if usable(p.mac) {
			own[p.mac] = true
		}
	}
	if usable(r.bridge) {
		own[r.bridge] = true
	}
	return own
}

// identify says what the device is, from time to time and when it changes.
func (c *Collector) identify(ctx context.Context, d *device, r *reading, sink collect.Sink) {
	same := d.previous != nil && d.previous.object == r.object && d.previous.name == r.name &&
		d.previous.description == r.description && d.previous.chassis == r.chassis && d.previous.product == r.product && slices.EqualFunc(d.previous.ports, r.ports, func(a, b port) bool { return a.mac == b.mac })
	if wait := d.identify.Sub(r.at); same && d.mac != "" && wait > 0 && wait <= identifyEvery {
		return
	}
	list, err := c.Known(ctx)
	if err != nil {
		return // the next reading tries again
	}
	mac, segment, seen := r.locate(d.Target, list, r.at.Add(-c.RecentAfter))
	// Reading a device makes it answer an ARP request, that the capture
	// sees: its place on the LAN is often known one reading later.
	if d.located++; !seen && d.located == 1 && c.Local(d.Target) {
		return
	}
	d.mac, d.segment = mac, segment
	if mac == "" {
		return // nothing safely identifies it
	}
	o := r.observation()
	o.MAC, o.Segment = mac, segment
	sink.Emit(o)
	d.identify = r.at.Add(identifyEvery)
}

// locate chooses the card that stands for the device. The address alone
// proves nothing: the card that uses it must be one of the device. seen
// tells that both agree.
func (r *reading) locate(t Target, list []inventory.Location, recent time.Time) (mac, segment string, seen bool) {
	own := r.cards()
	var users []inventory.Location
	for _, l := range list {
		if l.IP == t.Address.Addr() {
			users = append(users, l)
		}
	}
	for _, l := range users {
		if own[l.MAC] {
			return l.MAC, l.Segment, true
		}
	}
	if len(own) == 0 {
		// Some devices do not tell their addresses. The one that has just
		// answered is then the only recent user of the address.
		if len(users) == 1 && users[0].LastSeen.After(recent) {
			return users[0].MAC, users[0].Segment, true
		}
		return "", "", false
	}
	// Elsewhere, e.g. behind a router: an address given by a manufacturer.
	if global(r.bridge) {
		return r.bridge, "", false
	}
	for _, p := range r.ports {
		if global(p.mac) {
			return p.mac, "", false
		}
	}
	return "", "", false
}

// virtual addresses are shared by redundant routers.
var virtual = []string{"00:00:5e:", "00:00:0c:07:ac:", "00:07:b4:00:", "00:00:0c:9f:f", "00:05:73:a0:0"}

func usable(mac string) bool {
	return mac != "" && mac != "00:00:00:00:00:00" && first(mac)&1 == 0 &&
		!slices.ContainsFunc(virtual, func(p string) bool { return strings.HasPrefix(mac, p) })
}

func global(mac string) bool { return usable(mac) && first(mac)&2 == 0 }

func first(mac string) uint64 {
	n, _ := strconv.ParseUint(mac[:2], 16, 8)
	return n
}

func (r *reading) observation() inventory.Observation {
	// An answer does not prove the presence on a segment.
	o := inventory.Observation{Source: inventory.SourceSNMP, Kind: inventory.Documentary, ObservedAt: r.at.UTC()}
	add := func(name, value string, c inventory.Confidence, rule string) {
		if inventory.ValidText(value) {
			o.Attributes = append(o.Attributes, inventory.Attribute{Name: name, Value: value, Confidence: c, Rule: rule})
		}
	}
	add(inventory.AttrName, r.name, inventory.Medium, "snmp-system")
	add(inventory.AttrSNMPDescription, r.description, inventory.High, "snmp-system")
	add(inventory.AttrSNMPObject, strings.TrimPrefix(r.object, "."), inventory.High, "snmp-system")
	if r.services > 0 {
		add(inventory.AttrSNMPServices, strconv.Itoa(r.services), inventory.High, "snmp-system")
	}
	add(inventory.AttrSNMPProfile, r.profile, inventory.High, "snmp-profile")
	product := func(name, chassis, profile string) {
		if chassis != "" {
			add(name, chassis, inventory.High, "snmp-chassis")
		} else {
			add(name, profile, inventory.High, "snmp-profile")
		}
	}
	product(inventory.AttrVendor, r.chassis.vendor, r.product.vendor)
	product(inventory.AttrModel, r.chassis.model, r.product.model)
	product(inventory.AttrSerial, r.chassis.serial, r.product.serial)
	return o
}

// sample compares a reading with the previous one.
func (d *device) sample(at time.Time, r *reading, cause string) measure.Sample {
	s := measure.Sample{Target: d.Name, Address: d.Address.Addr().String(), MAC: d.mac, At: at.UTC(), Interfaces: []measure.Port{}}
	if r == nil {
		s.Cause = cause
		return s
	}
	s.At, s.Answered, s.Uptime, s.Truncated = r.at.UTC(), true, int64(r.uptime/100), r.truncated
	s.Printer, s.UPS = r.printer, r.ups
	var elapsed time.Duration
	before := make(map[int]port)
	if p := d.previous; p != nil {
		elapsed, s.Restarted = since(p, r)
		s.ElapsedMS = elapsed.Milliseconds()
		for _, q := range p.ports {
			before[q.index] = q
		}
	} else if d.last != nil {
		s.Restarted = restartedSince(*d.last, r)
	}
	for _, p := range r.ports {
		q, known := before[p.index]
		if p.kind == kindLoopback || p.status != "up" && (!known || q.status == p.status) {
			continue
		}
		if len(s.Interfaces) == maxPorts {
			s.Truncated = true
			break
		}
		port := measure.Port{Index: p.index, Name: p.name, Status: p.status, SpeedBPS: p.speed}
		// After a change of hardware, a number may designate another port.
		if known && elapsed > 0 && q.name == p.name && q.mac == p.mac && q.discontinuity == p.discontinuity {
			delta := func(position int) *uint64 { return difference(q, p, position, elapsed) }
			port.InOctets, port.OutOctets = delta(inOctets), delta(outOctets)
			port.InErrors, port.OutErrors = delta(inErrors), delta(outErrors)
			port.InDiscards, port.OutDiscards = delta(inDiscards), delta(outDiscards)
		}
		s.Interfaces = append(s.Interfaces, port)
	}
	return s
}

const (
	tick      = 10 * time.Millisecond
	wholeTurn = (1 << 32) * tick // the uptime starts again after 497 days
)

// since returns the time elapsed on the device, or zero after a restart.
func since(p, r *reading) (elapsed time.Duration, restarted bool) {
	expected := time.Duration(p.uptime)*tick + r.at.Sub(p.at)
	uptime := time.Duration(r.uptime) * tick
	tolerance := max(10*time.Second, r.at.Sub(p.at)/50)
	if uptime < expected-tolerance && uptime+wholeTurn <= expected+tolerance {
		uptime += wholeTurn
	}
	if uptime < expected-tolerance {
		return 0, true
	}
	return max(uptime-time.Duration(p.uptime)*tick, 0), false
}

// restartedSince compares with an answer to a previous run. Only the date
// links them, and it may be wrong after a power cut: an uptime that went back
// is enough, unless the 497 days may have passed.
func restartedSince(last measure.Sample, r *reading) bool {
	before, uptime := time.Duration(last.Uptime)*time.Second, time.Duration(r.uptime)*tick
	gap := max(r.at.Round(0).Sub(last.At), 0)
	tolerance := max(10*time.Second, gap/50)
	return uptime < before && uptime+wholeTurn > before+gap+tolerance
}

// difference is what a counter gained, or nil if that is uncertain.
func difference(q, p port, position int, elapsed time.Duration) *uint64 {
	old, current := q.counters[position], p.counters[position]
	if old == nil || current == nil || q.wide != p.wide {
		return nil
	}
	gained := *current - *old
	if (position == inOctets || position == outOctets) && !p.wide {
		// 32 bits are full within 34 s at 1 Gbit/s: the difference is
		// right only if the line is too slow to go round.
		most := float64(cmp.Or(p.speed, 1<<62)) / 8 * elapsed.Seconds()
		if most >= 1<<32 {
			return nil
		}
		gained &= 1<<32 - 1
		if float64(gained) > most*1.1+1<<16 {
			return nil // reset by hand
		}
	} else if *current < *old {
		return nil
	}
	return &gained
}
