package main

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"uuid"

	"tailscale.com/tsnet"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/ingesttest"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/store"
	"github.com/creynal/msp-probe/internal/syncer"
	"github.com/creynal/msp-probe/internal/tailnet"
)

// lab runs two probes and a fake API in a real tailnet made for tests.
type lab struct {
	dir     string
	failed  int
	cleanup []func()
}

// The methods of ingesttest.T.
func (l *lab) Helper()           {}
func (l *lab) Fatal(args ...any) { panic(fmt.Sprint(args...)) }
func (l *lab) Cleanup(fn func()) { l.cleanup = append(l.cleanup, fn) }
func (l *lab) TempDir() string {
	dir, err := os.MkdirTemp(l.dir, "api-")
	if err != nil {
		l.Fatal(err)
	}
	return dir
}

func (l *lab) check(what string, err error) bool {
	if err != nil {
		l.failed++
		fmt.Printf("FAIL   %s: %v\n", what, err)
		return false
	}
	fmt.Printf("OK     %s\n", what)
	return true
}

func want(ok bool, format string, args ...any) error {
	if ok {
		return nil
	}
	return fmt.Errorf(format, args...)
}

const labTimeout = 40 * time.Second

func (l *lab) probe(name string) *tailnet.Transport {
	dir := filepath.Join(l.dir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		l.Fatal(err)
	}
	return &tailnet.Transport{StateDir: dir, Hostname: "lab-" + name, Log: slog.New(slog.DiscardHandler)}
}

// node opens the identity of a probe, or the API, as a plain Tailscale node
// that accepts everything the policy lets through.
func (l *lab) node(dir, name, key string, tag string) (*tsnet.Server, []netip.Addr, string, error) {
	quiet := func(string, ...any) {}
	s := &tsnet.Server{Dir: dir, Hostname: "lab-" + name, AuthKey: key, AdvertiseTags: []string{tag}, UserLogf: quiet, Logf: quiet}
	ctx, cancel := context.WithTimeout(context.Background(), labTimeout)
	defer cancel()
	status, err := s.Up(ctx)
	if err != nil {
		s.Close()
		return nil, nil, "", err
	}
	return s, status.TailscaleIPs, strings.TrimSuffix(status.Self.DNSName, "."), nil
}

func try(p *tailnet.Transport, address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), labTimeout)
	defer cancel()
	conn, err := p.Dial(ctx, "tcp", address)
	if err == nil {
		conn.Close()
	}
	return err
}

// blocked fails if a connection from a plain node succeeds.
func blocked(from *tsnet.Server, ip netip.Addr, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := from.Dial(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		return nil
	}
	conn.Close()
	return errors.New("connection accepted")
}

func checkTailnet(dir string) (err error) {
	l := &lab{dir: dir}
	defer func() {
		for i := len(l.cleanup) - 1; i >= 0; i-- {
			l.cleanup[i]()
		}
		if r := recover(); r != nil {
			err = fmt.Errorf("lab interrupted: %v", r)
		}
	}()
	key, err := os.ReadFile(filepath.Join(dir, "ingest.key"))
	if err != nil {
		return err
	}
	api, _, host, err := l.node(filepath.Join(dir, "ingest"), "ingest", strings.TrimSpace(string(key)), "tag:ingest")
	if !l.check("fake API enrolled", err) {
		return errors.New("cannot continue")
	}
	l.Cleanup(func() { api.Close() })
	if err := os.Remove(filepath.Join(dir, "ingest.key")); err != nil {
		return err
	}
	listener, err := api.Listen("tcp", ":443")
	if err != nil {
		return err
	}
	if other, err := api.Listen("tcp", ":80"); err != nil {
		return err
	} else {
		l.Cleanup(func() { other.Close() })
	}

	// 1. Ingestion by the real client, through the tunnel.
	a, b := l.probe("probe-a"), l.probe("probe-b")
	l.Cleanup(a.Close)
	l.Cleanup(b.Close)
	s, err := store.Open(context.Background(), filepath.Join(dir, "store"), time.Now)
	if err != nil {
		return err
	}
	l.Cleanup(func() { s.Close() })
	probe := s.Probe().UUID
	server := ingesttest.Serve(l, probe, false, host, listener)
	local, err := api.LocalClient()
	if err != nil {
		return err
	}
	// As the real API must do, see docs/ingestion.md.
	server.Identify(func(r *http.Request) bool {
		who, err := local.WhoIs(r.Context(), r.RemoteAddr)
		return err == nil && who.Node != nil && slices.Equal(who.Node.Tags, []string{tailnet.Tag})
	})
	if err := l.transmit(s, a, server, host); !l.check("probe-a: enrollment and HTTPS ingestion, identified by the tailnet", err) {
		return errors.New("cannot continue")
	}
	var public *outbox.PublicIP
	for _, r := range server.Requests() {
		public = r.Batch.PublicIP
	}
	l.check("probe-a: public address received by the API", want(public != nil, "absent: is UDP blocked here?"))
	if public != nil {
		fmt.Printf("  compare with the box: IPv4 %v, IPv6 %v\n", public.V4, public.V6)
	}
	l.check("probe-b: enrollment and connection to the API", try(b, host+":443"))
	for _, name := range []string{"probe-a", "probe-b"} {
		_, err := os.Stat(filepath.Join(dir, name, tailnet.KeyFile))
		l.check(name+": enrollment key deleted", want(errors.Is(err, os.ErrNotExist), "file still present"))
	}

	// 2. Never outside the tunnel.
	l.check("no fallback to an Internet address", want(try(a, "example.com:443") != nil, "connection accepted"))

	// 3. The policy itself, without the protections of the probe.
	a.Close()
	b.Close()
	rawA, ipsA, nameA, err := l.node(filepath.Join(dir, "probe-a", "tsnet"), "probe-a", "", tailnet.Tag)
	if !l.check("probe-a: same identity after a restart, without a key", err) {
		return errors.New("cannot continue")
	}
	rawB, ipsB, nameB, err := l.node(filepath.Join(dir, "probe-b", "tsnet"), "probe-b", "", tailnet.Tag)
	if err != nil {
		return err
	}
	for _, n := range []*tsnet.Server{rawA, rawB} {
		if _, err := n.Listen("tcp", ":443"); err != nil {
			return err
		}
	}
	client, err := rawA.LocalClient()
	if err != nil {
		return err
	}
	status, err := client.Status(context.Background())
	if err != nil {
		return err
	}
	visible := false
	for _, p := range status.Peer {
		visible = visible || strings.TrimSuffix(p.DNSName, ".") == nameB
	}
	l.check("policy: probe-a does not see probe-b", want(!visible, "%s is visible", nameB))
	if visible {
		l.check("policy: probe-a → probe-b connection refused", blocked(rawA, ipsB[0], "443"))
	}
	ipsAPI, _ := api.TailscaleIPs()
	l.check("policy: probe-a → API, port 80 refused", blocked(rawA, ipsAPI, "80"))
	l.check("policy: API → probe-a refused", blocked(api, ipsA[0], "443"))
	l.check("policy: API → probe-b refused", blocked(api, ipsB[0], "443"))
	rawA.Close()
	rawB.Close()
	l.check("probe-b: reconnection to the API", try(b, host+":443"))
	b.Close()

	// 4. Revocation by a person, in the console.
	fmt.Printf("\nIn the Tailscale console of the test tailnet, delete the machine \"%s\"\n(Machines, menu …, Remove). Waiting for 10 min at most.\n\n", strings.SplitN(nameA, ".", 2)[0])
	var last error
	for end := time.Now().Add(10 * time.Minute); time.Now().Before(end); time.Sleep(10 * time.Second) {
		a.Close() // asks the coordination server again
		last = try(a, host+":443")
		if e, ok := errors.AsType[*syncer.TransportError](last); ok && e.State == health.Denied {
			break
		}
	}
	e, ok := errors.AsType[*syncer.TransportError](last)
	l.check("probe-a revoked: sending refused and reported", want(ok && e.State == health.Denied, "last result: %v", last))
	l.check("probe-b still works", try(b, host+":443"))

	if l.failed > 0 {
		return fmt.Errorf("%d checks failed", l.failed)
	}
	fmt.Println("\nAll checks passed.")
	return nil
}

// transmit sends a synthetic inventory with the real client.
func (l *lab) transmit(s *store.Store, p *tailnet.Transport, server *ingesttest.Server, host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	now := time.Now().UTC()
	if err := s.Update(ctx, func(tx *sql.Tx) error {
		r, err := inventory.Apply(ctx, tx, inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: now, Segment: "eth0",
			MAC: "00:11:22:00:00:0a", IPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}})
		if err != nil {
			return err
		}
		return outbox.Record(ctx, tx, outbox.Change{Touched: []uuid.UUID{r.Device}, RecentAfter: 15 * time.Minute,
			Health: health.Snapshot{Service: health.Service{Version: "lab", StartedAt: now, Heartbeat: now}}})
	}); err != nil {
		return err
	}
	// The slot depends on the identity: the clock is moved just before it.
	id := s.Probe().UUID
	const period = 5 * 60 * 1000
	offset := int64(binary.BigEndian.Uint32(id[:4]) % period)
	shift := time.Duration((offset-now.UnixMilli()%period+period)%period-3000) * time.Millisecond
	done := make(chan report, 1)
	go (&syncer.Syncer{
		Access: syncer.Access{Host: host, Customer: ingesttest.Customer, Site: ingesttest.Site, CAFile: server.File("ca.pem")}, Probe: id, Dial: p.Dial, PublicIP: p.PublicIP,
		Update: s.Update, Now: func() time.Time { return time.Now().Add(shift) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}).Run(ctx, firstReport(done))
	select {
	case r := <-done:
		if r.err != nil {
			return r.err
		}
	case <-ctx.Done():
		return errors.New("nothing sent in 2 min")
	}
	known := 0
	server.View(func(r *ingesttest.Receiver) { known = len(r.Devices) })
	return want(known == 1, "%d devices received, expected 1", known)
}

type report struct{ err error }

type firstReport chan report

func (d firstReport) Report(_ string, _ health.State, err error) {
	select {
	case d <- report{err}:
	default:
	}
}
