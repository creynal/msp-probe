package collect

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

const (
	// startDelay keeps a service that restarts in a loop from sending.
	startDelay = 30 * time.Second
	// forgetAfter ends the checks of a device that left.
	forgetAfter = 24 * time.Hour
)

// Scope is what the configuration allows the probe to ask about.
type Scope struct {
	Interfaces []string
	Segments   []netip.Prefix
	Exclusions []netip.Prefix
}

func (s Scope) allows(ip netip.Addr) bool {
	in := func(p netip.Prefix) bool { return p.Contains(ip) }
	return slices.ContainsFunc(s.Segments, in) && !slices.ContainsFunc(s.Exclusions, in)
}

// Source returns the local address from which the probe may contact ip, which
// must be in scope and reachable without a router.
func (s Scope) Source(ip netip.Addr, own []netip.Prefix) (netip.Addr, bool) {
	source, ok := sourceFor(ip, own)
	return source, ok && s.allows(ip)
}

// Verifier sends ARP requests. ARP never crosses a router, and a host
// answers it even when its firewall blocks ICMP. The answers are seen by
// the listener like any other frame.
type Verifier struct {
	Scope
	KnownEvery     time.Duration // zero: off
	Discovery      []netip.Prefix
	DiscoveryEvery time.Duration
	PerSecond      int // shared by all requests

	Known     func(ctx context.Context) ([]inventory.Location, error)
	Open      func(name string) (capture.Sender, error)
	Addresses func(name string) ([]netip.Prefix, error)
	Now       func() time.Time
	Log       *slog.Logger
}

// Run asks until ctx ends. It has nothing to emit by itself.
func (v *Verifier) Run(ctx context.Context, sink Sink) {
	budget := time.NewTicker(time.Second / time.Duration(v.PerSecond))
	defer budget.Stop()
	var rounds sync.WaitGroup
	defer rounds.Wait()
	if v.KnownEvery > 0 {
		rounds.Go(func() {
			repeat(ctx, v.KnownEvery, v.Log, "known device checks", reporter(sink, health.KnownDevices, health.Partial), func() error { return v.checkKnown(ctx, budget.C) })
		})
	}
	if len(v.Discovery) > 0 {
		rounds.Go(func() {
			repeat(ctx, v.DiscoveryEvery, v.Log, "discovery", reporter(sink, health.Discovery, health.Partial), func() error { return v.discover(ctx, budget.C) })
		})
	}
}

func reporter(sink Sink, name string, failure health.State) func(error) {
	return func(err error) { sink.Report(name, failure, err) }
}

// repeat runs a round after startDelay, then periodically. It reports
// failures only when their cause changes.
func repeat(ctx context.Context, every time.Duration, log *slog.Logger, what string, report func(error), round func() error) {
	timer := time.NewTimer(startDelay)
	defer timer.Stop()
	reported := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		err := round()
		if ctx.Err() != nil {
			return
		}
		report(err)
		switch {
		case err != nil && err.Error() != reported:
			reported = err.Error()
			log.Warn(what+" incomplete", "cause", reported)
		case err == nil && reported != "":
			reported = ""
			log.Info(what + " restored")
		}
		timer.Reset(every)
	}
}

// checkKnown asks the devices that have been quiet for half a period.
func (v *Verifier) checkKnown(ctx context.Context, budget <-chan time.Time) error {
	known, err := v.Known(ctx)
	if err != nil {
		return err
	}
	now := v.Now()
	var errs []error
	for _, name := range v.Interfaces {
		var targets []netip.Addr
		for _, l := range known {
			if quiet := now.Sub(l.LastSeen); l.Segment == name && quiet >= v.KnownEvery/2 && quiet < forgetAfter {
				targets = append(targets, l.IP)
			}
		}
		if len(targets) == 0 {
			continue
		}
		own, err := v.Addresses(name)
		if err == nil {
			err = v.ask(ctx, budget, name, own, slices.Values(targets))
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (v *Verifier) discover(ctx context.Context, budget <-chan time.Time) error {
	covered := make([]bool, len(v.Discovery))
	var errs []error
	for _, name := range v.Interfaces {
		own, err := v.Addresses(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for i, segment := range v.Discovery {
			if !slices.ContainsFunc(own, segment.Overlaps) || covered[i] {
				continue
			}
			covered[i] = true
			errs = append(errs, v.ask(ctx, budget, name, own, func(yield func(netip.Addr) bool) {
				for ip := segment.Addr(); segment.Contains(ip) && yield(ip); ip = ip.Next() {
				}
			}))
		}
	}
	if slices.Contains(covered, false) {
		errs = append(errs, health.Fault(health.CauseInterface, "no local interface with an address in the segment"))
	}
	return errors.Join(errs...)
}

// ask is the only place that sends. Every target is checked here, whatever
// its origin: the network itself suggests the addresses of known devices.
func (v *Verifier) ask(ctx context.Context, budget <-chan time.Time, name string, own []netip.Prefix, targets func(func(netip.Addr) bool)) error {
	out, err := v.Open(name)
	if err != nil {
		return err
	}
	defer out.Close()
	for ip := range targets {
		source, ok := v.Source(ip, own)
		if !ok {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-budget:
		}
		if err := out.Send(arpRequest(out.MAC(), source, ip)); err != nil {
			return err
		}
	}
	return nil
}

// sourceFor returns the local address from which the target is reachable
// without a router. Network, broadcast and own addresses are not targets.
func sourceFor(ip netip.Addr, own []netip.Prefix) (netip.Addr, bool) {
	if !ip.Is4() {
		return netip.Addr{}, false
	}
	var source netip.Addr
	for _, p := range own {
		if p.Addr() == ip {
			return netip.Addr{}, false
		}
		if !p.Contains(ip) || source.IsValid() {
			continue
		}
		if p.Bits() < 31 && (ip == p.Masked().Addr() || !p.Contains(ip.Next())) {
			return netip.Addr{}, false
		}
		source = p.Addr()
	}
	return source, source.IsValid()
}

func arpRequest(mac net.HardwareAddr, source, target netip.Addr) []byte {
	frame := append(make([]byte, 0, 60), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	frame = append(append(frame, mac...), 0x08, 0x06)
	frame = append(frame, 0, 1, 8, 0, 6, 4, 0, 1)
	frame = append(append(frame, mac...), source.AsSlice()...)
	frame = append(append(frame, 0, 0, 0, 0, 0, 0), target.AsSlice()...)
	return frame[:60] // zero padding up to the Ethernet minimum
}
