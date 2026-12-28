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
	"net/netip"
	"os"
	"path/filepath"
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
		fmt.Printf("ÉCHEC  %s : %v\n", what, err)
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
	return errors.New("connexion acceptée")
}

func checkTailnet(dir string) (err error) {
	l := &lab{dir: dir}
	defer func() {
		for i := len(l.cleanup) - 1; i >= 0; i-- {
			l.cleanup[i]()
		}
		if r := recover(); r != nil {
			err = fmt.Errorf("laboratoire interrompu : %v", r)
		}
	}()
	key, err := os.ReadFile(filepath.Join(dir, "ingest.key"))
	if err != nil {
		return err
	}
	api, _, host, err := l.node(filepath.Join(dir, "ingest"), "ingest", strings.TrimSpace(string(key)), "tag:ingest")
	if !l.check("fausse API enrôlée", err) {
		return errors.New("impossible de continuer")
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
	if err := l.transmit(s, a, server, host); !l.check("probe-a : enrôlement et ingestion en HTTPS", err) {
		return errors.New("impossible de continuer")
	}
	l.check("probe-b : enrôlement et connexion à l'API", try(b, host+":443"))
	for _, name := range []string{"probe-a", "probe-b"} {
		_, err := os.Stat(filepath.Join(dir, name, tailnet.KeyFile))
		l.check(name+" : clé d'enrôlement supprimée", want(errors.Is(err, os.ErrNotExist), "fichier encore présent"))
	}

	// 2. Never outside the tunnel.
	l.check("aucun repli vers une adresse d'Internet", want(try(a, "example.com:443") != nil, "connexion acceptée"))

	// 3. The policy itself, without the protections of the probe.
	a.Close()
	b.Close()
	rawA, ipsA, nameA, err := l.node(filepath.Join(dir, "probe-a", "tsnet"), "probe-a", "", tailnet.Tag)
	if !l.check("probe-a : même identité après redémarrage, sans clé", err) {
		return errors.New("impossible de continuer")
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
	l.check("politique : probe-a ne voit pas probe-b", want(!visible, "%s est visible", nameB))
	if visible {
		l.check("politique : connexion probe-a → probe-b refusée", blocked(rawA, ipsB[0], "443"))
	}
	ipsAPI, _ := api.TailscaleIPs()
	l.check("politique : probe-a → API, port 80 refusé", blocked(rawA, ipsAPI, "80"))
	l.check("politique : API → probe-a refusée", blocked(api, ipsA[0], "443"))
	l.check("politique : API → probe-b refusée", blocked(api, ipsB[0], "443"))
	rawA.Close()
	rawB.Close()
	l.check("probe-b : reconnexion à l'API", try(b, host+":443"))
	b.Close()

	// 4. Revocation by a person, in the console.
	fmt.Printf("\nDans la console Tailscale du tailnet de test, supprimer la machine « %s »\n(Machines, menu …, Remove). Attente de 10 min au plus.\n\n", strings.SplitN(nameA, ".", 2)[0])
	var last error
	for end := time.Now().Add(10 * time.Minute); time.Now().Before(end); time.Sleep(10 * time.Second) {
		a.Close() // asks the coordination server again
		last = try(a, host+":443")
		if e, ok := errors.AsType[*syncer.TransportError](last); ok && e.State == health.Denied {
			break
		}
	}
	e, ok := errors.AsType[*syncer.TransportError](last)
	l.check("probe-a révoquée : envoi refusé et signalé", want(ok && e.State == health.Denied, "dernier résultat : %v", last))
	l.check("probe-b fonctionne encore", try(b, host+":443"))

	if l.failed > 0 {
		return fmt.Errorf("%d contrôles en échec", l.failed)
	}
	fmt.Println("\nTous les contrôles ont réussi.")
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
		Access: syncer.Access{Host: host, TokenFile: server.File("token"), CAFile: server.File("ca.pem")}, Probe: id, Dial: p.Dial,
		Update: s.Update, Now: func() time.Time { return time.Now().Add(shift) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}).Run(ctx, firstReport(done))
	select {
	case r := <-done:
		if r.err != nil {
			return r.err
		}
	case <-ctx.Done():
		return errors.New("aucun envoi en 2 min")
	}
	known := 0
	server.View(func(r *ingesttest.Receiver) { known = len(r.Devices) })
	return want(known == 1, "%d appareils reçus, 1 attendu", known)
}

type report struct{ err error }

type firstReport chan report

func (d firstReport) Report(_ string, _ health.State, err error) {
	select {
	case d <- report{err}:
	default:
	}
}
