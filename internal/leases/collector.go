package leases

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/creynal/msp-probe/internal/collect"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	startDelay = 30 * time.Second
	checkEvery = 5 * time.Minute
	// Most leases never change: confirming them at each export would wear
	// the SD card.
	confirmEvery = 6 * time.Hour
	emitPause    = 10 * time.Millisecond // the queue of the listener is short
)

// Collector imports the leases exported by a Windows DHCP server.
type Collector struct {
	File     string
	Scopes   []netip.Prefix // networks of the site: the server may have others
	MaxAge   time.Duration  // an older export is refused
	Excluded func(ip netip.Addr) bool
	Host     []string // addresses of the cards of this machine
	Known    func(ctx context.Context) ([]inventory.Location, error)
	Now      func() time.Time
	Log      *slog.Logger
}

type mention struct {
	text string
	at   time.Time
}

type run struct {
	*Collector
	mentions map[string]mention // by MAC address
	imported time.Time
	reported string
}

// Run imports each new export until ctx ends.
func (c *Collector) Run(ctx context.Context, sink collect.Sink) {
	r := run{Collector: c, mentions: make(map[string]mention)}
	timer := time.NewTimer(startDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		err := r.check(ctx, sink)
		if ctx.Err() != nil {
			return
		}
		r.report(sink, err)
		timer.Reset(checkEvery)
	}
}

// check reads the file again even if it did not change: leases expire, and
// a private address may have been located since.
func (r *run) check(ctx context.Context, sink collect.Sink) error {
	data, err := readFile(r.File)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return failure{health.Unreachable, health.CauseFile, "file missing"}
	case errors.Is(err, fs.ErrPermission):
		return failure{health.Denied, health.CauseFile, "file not readable by this account"}
	case err != nil:
		return failure{health.Unreachable, health.CauseFile, err.Error()}
	}
	now := r.Now()
	e, err := parse(data, now, r.Scopes)
	if err != nil {
		return err
	}
	if now.Sub(e.at) > r.MaxAge {
		return failure{health.Partial, health.CauseOutdated, "export of " + e.at.Format("2006-01-02 15:04") + " UTC too old, ignored"}
	}
	known, err := r.Known(ctx)
	if err != nil {
		return failure{health.Partial, health.CauseLocal, "local inventory unavailable"}
	}
	list, unlocated := r.describe(e, known)
	before := r.mentions
	r.mentions = make(map[string]mention, len(list))
	for _, o := range list {
		m := mention{fmt.Sprint(o.Segment, o.Attributes), e.at}
		if old := before[o.MAC]; old.text == m.text && e.at.Sub(old.at).Abs() < confirmEvery {
			r.mentions[o.MAC] = old
			continue
		}
		r.mentions[o.MAC] = m
		sink.Emit(o)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(emitPause):
		}
	}
	if !e.at.Equal(r.imported) {
		r.imported = e.at
		r.Log.Info("Windows DHCP leases imported", "devices", len(list), "expired", e.expired, "off_site", e.outside,
			"without_mac", e.noMAC, "unknown_private_mac", unlocated)
	}
	return e.problem()
}

// describe mentions each client once. A lease proves neither a presence nor
// the use of the address, and never merges two devices.
func (r *run) describe(e *export, known []inventory.Location) (list []inventory.Observation, unlocated int) {
	segments := make(map[string]string)
	for _, l := range known {
		if segment, seen := segments[l.MAC]; seen && segment != l.Segment {
			l.Segment = "" // on several segments: which one is meant is unknown
		}
		segments[l.MAC] = l.Segment
	}
	index := make(map[string]int)
	for _, l := range e.leases {
		if r.Excluded(l.ip) || slices.Contains(r.Host, l.mac) {
			continue
		}
		at, seen := index[l.mac]
		if !seen {
			o := inventory.Observation{Source: inventory.SourceDHCPWindows, Kind: inventory.Documentary, ObservedAt: e.at,
				MAC: l.mac, Segment: segments[l.mac]}
			if o.Segment == "" && private(l.mac) {
				unlocated++ // means nothing outside a segment
				continue
			}
			at = len(list)
			index[l.mac] = at
			list = append(list, o)
		}
		add := func(name, value string, c inventory.Confidence) {
			a := inventory.Attribute{Name: name, Value: value, Confidence: c, Rule: "dhcp-windows-lease"}
			if inventory.ValidText(value) && !slices.Contains(list[at].Attributes, a) {
				list[at].Attributes = append(list[at].Attributes, a)
			}
		}
		// As reliable as a grant heard on the LAN: the latest one prevails.
		add(inventory.AttrDHCPLease, l.ip.String(), inventory.Medium)
		// Low: what the device announces by itself comes first.
		add(inventory.AttrName, l.name, inventory.Low)
	}
	return list, unlocated
}

func (r *run) report(sink collect.Sink, err error) {
	f, _ := errors.AsType[failure](err)
	sink.Report(health.DHCPWindows, f.state, err)
	if f.text == r.reported {
		return
	}
	if err != nil {
		r.Log.Warn("Windows DHCP lease import incomplete", "cause", f.text)
	} else {
		r.Log.Info("Windows DHCP lease import restored")
	}
	r.reported = f.text
}

func usable(mac string) bool { return mac != "00:00:00:00:00:00" && first(mac)&1 == 0 }

// private reports a locally administered address, often random.
func private(mac string) bool { return first(mac)&2 != 0 }

func first(mac string) uint64 {
	n, _ := strconv.ParseUint(mac[:2], 16, 8)
	return n
}
