package syncer

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/ingesttest"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/store"
)

type report struct {
	state health.State
	cause string
}

// fixture runs the syncer against the local server, in simulated time.
type fixture struct {
	t      *testing.T
	s      *store.Store
	api    *ingesttest.Server
	syncer *Syncer

	mu      sync.Mutex
	reports []report // changes only
	log     bytes.Buffer
	stop    func()
}

func (f *fixture) Report(name string, state health.State, err error) {
	r := report{state: state}
	if err != nil {
		r.cause = health.CodeOf(err) + ": " + err.Error()
	}
	if name != health.Sync {
		f.t.Errorf("collector %q", name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := len(f.reports); n == 0 || f.reports[n-1] != r {
		f.reports = append(f.reports, r)
	}
}

// Write implements the output of the log.
func (f *fixture) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.log.Write(b)
}

func (f *fixture) logged() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.log.String()
}

// last returns the latest report, zero if none.
func (f *fixture) last() (r report) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := len(f.reports); n > 0 {
		r = f.reports[n-1]
	}
	return r
}

func simulate(t *testing.T, clients bool, fn func(f *fixture)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		s, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "state"), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		f := &fixture{t: t, s: s, api: ingesttest.NewServer(t, s.Probe().UUID, clients)}
		access := Access{Host: ingesttest.Host, Customer: ingesttest.Customer, Site: ingesttest.Site, CAFile: f.api.File("ca.pem"), TokenFile: f.api.File("token")}
		if clients {
			f.api.Issue(t, "probe", "probe")
			access.TokenFile, access.ClientCert, access.ClientKey = "", f.api.File("probe.pem"), f.api.File("probe.key")
		}
		f.syncer = &Syncer{Access: access, Probe: s.Probe().UUID, Dial: f.api.Dial, Update: s.Update, Now: time.Now,
			Log: slog.New(slog.NewTextHandler(f, nil))}
		// The slot depends on a random identity. Start halfway between two:
		// a series must not straddle the end of a wait of sendEvery.
		time.Sleep(f.syncer.untilSlot() + sendEvery/2)
		f.start()
		defer func() { f.stop() }()
		fn(f)
	})
}

func (f *fixture) start() {
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.syncer.Run(ctx, f)
	}()
	f.stop = func() {
		cancel()
		<-done
	}
}

func (f *fixture) update(fn func(tx *sql.Tx) error) {
	f.t.Helper()
	if err := f.s.Update(f.t.Context(), fn); err != nil {
		f.t.Fatal(err)
	}
}

// fill queues events that the receiver ignores or accepts, of a given size.
func (f *fixture) fill(n, size int) {
	f.t.Helper()
	f.update(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO sync_state (id, stream, last_event, next_sweep, next_snapshot) VALUES (1, ?, 0, 0, 0)
			ON CONFLICT DO NOTHING`, uuid.NewV4().String()); err != nil {
			return err
		}
		for range n {
			data := fmt.Sprintf(`{"service":{"version":%q,"started_at":"2026-01-02T08:00:00Z","heartbeat_at":"2026-01-02T08:00:00Z","stopped_at":null,"frames":0,"rejected":0,"lost":0},"collectors":[],"queue":{"pending":0,"rejected":0}}`,
				strings.Repeat("x", size))
			if _, err := tx.Exec("INSERT INTO outbox (uuid, type, at, data) VALUES (?, 'health', ?, ?)", uuid.NewV4().String(), time.Now().UnixMilli(), data); err != nil {
				return err
			}
		}
		return nil
	})
}

func (f *fixture) counts() (c outbox.Counts) {
	f.t.Helper()
	f.update(func(tx *sql.Tx) (err error) { c, err = outbox.Count(f.t.Context(), tx); return err })
	return c
}

func (f *fixture) wait(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func (f *fixture) want(pending, rejected int, last report) {
	f.t.Helper()
	if got := f.counts(); got.Pending != pending || got.Rejected != rejected {
		f.t.Errorf("queue = %+v, want %d pending, %d rejected", got, pending, rejected)
	}
	if got := f.last(); got != last {
		f.t.Errorf("last report = %q, want %q", got, last)
	}
}

func ids(b outbox.Batch) (list []uuid.UUID) {
	for _, e := range b.Events {
		list = append(list, e.ID)
	}
	return list
}

var (
	healthy = report{state: health.Healthy}
	waiting = report{health.Pending, "approval: waiting for approval of the probe, customer and site in the API (503)"}
)

func TestPeriodicSending(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.wait(sendEvery)
		if f.last() != (report{}) || len(f.api.Requests()) != 0 {
			t.Error("an empty queue proves nothing and needs no request")
		}
		f.fill(1200, 10)
		f.wait(sendEvery + 3*batchPause) // whatever the slot, time for three batches
		f.want(0, 0, healthy)
		first := f.api.Requests()
		if len(first) != 3 || len(first[0].Batch.Events) != 500 || len(first[2].Batch.Events) != 200 {
			t.Fatalf("%d requests", len(first))
		}
		// The name reaches the private transport unresolved.
		if first[0].Address != ingesttest.Host+":443" {
			t.Errorf("address = %q", first[0].Address)
		}
		f.fill(1, 10)
		f.wait(sendEvery)
		second := f.api.Requests()
		if len(second) != 1 || second[0].At.Sub(first[0].At).Round(time.Second)%sendEvery != 0 { // the same offset
			t.Errorf("second series = %v", second)
		}
	})
}

func TestSlots(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 8, 0, 0, 1, time.UTC)
	s := Syncer{Now: func() time.Time { return now }}
	seen := make(map[time.Duration]bool)
	for range 200 {
		s.Probe = uuid.NewV4()
		wait := s.untilSlot()
		if wait <= 0 || wait > sendEvery {
			t.Fatalf("wait = %s", wait)
		}
		seen[wait.Truncate(time.Minute)] = true
		at := now
		now = now.Add(wait)
		if again := s.untilSlot(); (again - sendEvery).Abs() > time.Millisecond {
			t.Fatalf("next wait = %s", again)
		}
		now = at
	}
	if len(seen) < 5 {
		t.Errorf("slots are not spread: %v", seen)
	}
}

// After each failure nothing is lost, then the same events are sent again.
func TestFailures(t *testing.T) {
	t.Parallel()
	big := `{"schema_version":1,"accepted":[],"rejected":[]}` + strings.Repeat(" ", maxResponse) // valid but for its size
	incoherent := report{health.Partial, "protocol: inconsistent response from the API"}
	other := "77777777-7777-4777-8777-777777777777"
	for _, tt := range []struct {
		name     string
		fault    ingesttest.Fault
		want     report
		min, max time.Duration // before the next request
	}{
		{"400", ingesttest.Status(400), report{health.Partial, "http_400: batch refused by the API (400)"}, time.Hour, 75 * time.Minute},
		{"429 in seconds", ingesttest.Status(429, "Retry-After", "600"), report{health.Unreachable, "http_429: HTTP 429 response from the API"}, 10 * time.Minute, 750 * time.Second},
		{"429 excessive", ingesttest.Status(429, "Retry-After", "99999999999999999999999"), report{health.Unreachable, "http_429: HTTP 429 response from the API"}, time.Hour, 75 * time.Minute},
		{"429 immediate", ingesttest.Status(429, "Retry-After", "0"), report{health.Unreachable, "http_429: HTTP 429 response from the API"}, 30 * time.Second, 40 * time.Second},
		{"503 with a date", func(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
			ingesttest.Status(503, "Retry-After", time.Now().Add(20*time.Minute).UTC().Format(http.TimeFormat))(w, r, next)
		}, waiting, 19 * time.Minute, 25 * time.Minute},
		{"503 waiting for a person", ingesttest.Status(503, "Retry-After", "300"), waiting, 5 * time.Minute, 375 * time.Second},
		{"503 alone", ingesttest.Status(503), report{health.Unreachable, "http_503: API unavailable (503)"}, 30 * time.Second, 40 * time.Second},
		{"503 unreadable", ingesttest.Status(503, "Retry-After", "soon"), report{health.Unreachable, "http_503: API unavailable (503)"}, 30 * time.Second, 40 * time.Second},
		{"500", ingesttest.Status(500), report{health.Unreachable, "http_500: HTTP 500 response from the API"}, 30 * time.Second, 40 * time.Second},
		{"204", ingesttest.Status(204), report{health.Partial, "http_204: HTTP 204 response from the API"}, 30 * time.Second, 40 * time.Second},
		{"redirect", ingesttest.Status(307, "Location", "https://"+ingesttest.Host+"/elsewhere"), report{health.Partial, "redirect: redirect refused"}, 30 * time.Second, 40 * time.Second},
		{"cut before", func(http.ResponseWriter, *http.Request, http.HandlerFunc) { panic(http.ErrAbortHandler) }, report{health.Unreachable, "unreachable: API unreachable"}, 30 * time.Second, 40 * time.Second},
		{"cut after reception", ingesttest.Cut, report{health.Unreachable, "unreachable: API unreachable"}, 30 * time.Second, 40 * time.Second},
		{"silent", func(_ http.ResponseWriter, r *http.Request, _ http.HandlerFunc) { <-r.Context().Done() }, report{health.Unreachable, "timeout: no response from the API in time"}, 90 * time.Second, 100 * time.Second},
		{"endless body", func(w http.ResponseWriter, r *http.Request, _ http.HandlerFunc) {
			w.Header().Set("Content-Type", "application/json")
			for w.(http.Flusher).Flush(); r.Context().Err() == nil; time.Sleep(time.Second) {
				io.WriteString(w, " ")
				w.(http.Flusher).Flush()
			}
		}, report{health.Unreachable, "timeout: no response from the API in time"}, 90 * time.Second, 100 * time.Second},
		{"excessive body", ingesttest.Body(big), incoherent, 30 * time.Second, 40 * time.Second},
		{"excessive header", ingesttest.Status(200, "X-Padding", strings.Repeat("x", 2*maxHeader)), report{health.Unreachable, "unreachable: API unreachable"}, 30 * time.Second, 40 * time.Second},
		{"HTML", func(w http.ResponseWriter, _ *http.Request, _ http.HandlerFunc) { io.WriteString(w, "<html>") }, incoherent, 30 * time.Second, 40 * time.Second},
		{"empty body", ingesttest.Body(""), incoherent, 30 * time.Second, 40 * time.Second},
		{"other version", ingesttest.Body(`{"schema_version":2,"accepted":[],"rejected":[]}`), incoherent, 30 * time.Second, 40 * time.Second},
		{"command", ingesttest.Body(`{"schema_version":1,"accepted":[],"rejected":[],"command":"reboot"}`), incoherent, 30 * time.Second, 40 * time.Second},
		{"duplicate field", ingesttest.Body(`{"schema_version":1,"accepted":[],"accepted":[],"rejected":[]}`), incoherent, 30 * time.Second, 40 * time.Second},
		{"trailing data", ingesttest.Body(`{"schema_version":1,"accepted":[],"rejected":[]}}`), incoherent, 30 * time.Second, 40 * time.Second},
		{"event never sent", ingesttest.Body(`{"schema_version":1,"accepted":["` + other + `"],"rejected":[]}`), incoherent, 30 * time.Second, 40 * time.Second},
		{"nothing acknowledged", ingesttest.Body(`{"schema_version":1,"accepted":[],"rejected":[]}`), report{health.Partial, "protocol: no event acknowledged by the API"}, 30 * time.Second, 40 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			simulate(t, false, func(f *fixture) {
				f.fill(3, 10)
				f.api.Fail(tt.fault)
				f.wait(f.syncer.untilSlot() + 10*time.Millisecond)
				for f.last() == (report{}) {
					f.wait(time.Second)
				}
				f.want(3, 0, tt.want)
				first := f.api.Requests()
				if len(first) != 1 {
					t.Fatalf("%d requests, want 1", len(first))
				}
				f.wait(tt.max + time.Second)
				second := f.api.Requests()
				if len(second) != 1 {
					t.Fatalf("%d further requests, want 1", len(second))
				}
				if gap := second[0].At.Sub(first[0].At); gap < tt.min || gap > tt.max {
					t.Errorf("retried after %s, want %s to %s", gap, tt.min, tt.max)
				}
				if !reflect.DeepEqual(ids(first[0].Batch), ids(second[0].Batch)) {
					t.Error("the identifiers changed")
				}
				f.want(0, 0, healthy)
			})
		})
	}
}

// The delay grows up to a limit, and starts again after a success.
func TestBackoff(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.fill(1, 10)
		f.stop()
		var up atomic.Bool
		var attempts []time.Time // read once the service is stopped, or up
		f.syncer.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if up.Load() {
				return f.api.Dial(ctx, network, address)
			}
			attempts = append(attempts, time.Now())
			return nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
		}
		f.start()
		f.wait(7 * 24 * time.Hour)
		up.Store(true)
		f.wait(maxBackoff * 5 / 4)
		f.want(0, 0, healthy)
		f.stop()
		if f.syncer.failures != 0 {
			t.Error("the delay was not reset")
		}
		for i := 1; i < len(attempts); i++ {
			low := min(minBackoff<<min(i-1, 10), maxBackoff)
			if gap := attempts[i].Sub(attempts[i-1]); gap < low || gap > low*5/4+time.Second {
				t.Fatalf("attempt %d after %s, want about %s", i, gap, low)
			}
		}
		if len(attempts) < 130 || len(attempts) > 180 {
			t.Errorf("%d attempts in a week", len(attempts))
		}
		if n := strings.Count(f.logged(), "\n"); n != 2 {
			t.Errorf("%d log lines for one outage and its end", n)
		}
	})
}

// Refused credentials are not tried again and again, but new ones are used
// at the next slot.
func TestRefusedCredentials(t *testing.T) {
	t.Parallel()
	for _, code := range []int{401, 403} {
		simulate(t, false, func(f *fixture) {
			f.fill(2, 10)
			f.api.Fail(ingesttest.Status(code), ingesttest.Status(code))
			f.wait(5 * time.Hour)
			denied := report{health.Denied, fmt.Sprintf("credentials: authentication refused by the API (%d)", code)}
			f.want(2, 0, denied)
			if n := len(f.api.Requests()); n != 1 {
				t.Errorf("%d attempts with refused credentials", n)
			}
			f.wait(2 * time.Hour)
			if n := len(f.api.Requests()); n != 1 {
				t.Errorf("%d attempts after six hours, want 1", n)
			}
			f.want(2, 0, denied)
			// Any change of the file counts, here a final line.
			if err := os.WriteFile(f.syncer.Access.TokenFile, []byte(ingesttest.Token), 0o600); err != nil {
				t.Fatal(err)
			}
			f.wait(sendEvery)
			f.want(0, 0, healthy)
			if strings.Contains(f.logged(), ingesttest.Token) {
				t.Error("the log holds the token")
			}
		})
	}
}

// Without a certificate or a token, the API recognizes a probe by its
// connection in the private network.
func TestNetworkIdentity(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.stop()
		f.syncer.Access.TokenFile = ""
		f.api.Identify(func(*http.Request) bool { return true })
		f.fill(1, 10)
		f.start()
		f.wait(sendEvery)
		f.want(0, 0, healthy)
		requests := f.api.Requests()
		if len(requests) != 1 || requests[0].Batch.Customer != ingesttest.Customer || requests[0].Batch.Site != ingesttest.Site {
			t.Errorf("requests = %+v", requests)
		}

		// Blocked: no insistence, and nothing is lost.
		f.stop()
		f.api.Identify(func(*http.Request) bool { return false })
		f.fill(1, 10)
		f.start()
		f.wait(5 * time.Hour)
		f.want(1, 0, report{health.Denied, "credentials: authentication refused by the API (403)"})
		if n := len(f.api.Requests()); n != 1 {
			t.Errorf("%d attempts while blocked, want 1", n)
		}
	})
}

// A site that the API does not know loses nothing: the data waits until
// someone corrects either side.
func TestUnknownSite(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.stop()
		f.syncer.Access.Site = "headquarter"
		f.fill(3, 10)
		f.start()
		f.wait(time.Hour)
		f.want(3, 0, waiting)
		if log := f.logged(); strings.Count(log, "\n") != 1 || strings.Contains(log, "WARN") {
			t.Errorf("waiting for a person is not a failure:\n%s", log)
		}
		if n := len(f.api.Requests()); n < 8 || n > 13 { // every 5 min, plus up to a quarter
			t.Errorf("%d attempts in an hour", n)
		}
		f.stop()
		f.syncer.Access.Site = ingesttest.Site
		f.start()
		f.wait(sendEvery)
		f.want(0, 0, healthy)
	})
}

// slowClose leaves time for the server to react to the end of the TLS session.
type slowClose struct{ net.Conn }

func (c slowClose) Close() error {
	time.Sleep(time.Second)
	return c.Conn.Close()
}

// At the deadline the probe ends the session, and the API may then finish its
// response properly: it is still late, not incoherent.
func TestLateEndOfResponse(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.stop()
		dial := f.syncer.Dial
		f.syncer.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := dial(ctx, network, address)
			return slowClose{c}, err
		}
		f.fill(1, 10)
		f.api.Fail(func(w http.ResponseWriter, r *http.Request, _ http.HandlerFunc) {
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		f.start()
		f.wait(f.syncer.untilSlot() + requestTimeout + 5*time.Second)
		f.want(1, 0, report{health.Unreachable, "timeout: no response from the API in time"})
	})
}

func TestClientCertificate(t *testing.T) {
	t.Parallel()
	simulate(t, true, func(f *fixture) {
		f.fill(1, 10)
		f.wait(sendEvery)
		f.want(0, 0, healthy)

		// A certificate from an authority that the API does not know.
		stranger := ingesttest.NewServer(f.t, f.syncer.Probe, true)
		stranger.Issue(f.t, "probe", "probe")
		good := f.syncer.Access
		f.stop()
		f.syncer.Access.ClientCert, f.syncer.Access.ClientKey = stranger.File("probe.pem"), stranger.File("probe.key")
		f.fill(1, 10)
		f.api.Requests()
		f.start()
		f.wait(sendEvery)
		// The connection may be closed before the refusal is read.
		if last := f.last(); f.counts().Pending != 1 || last.state != health.Denied && last.cause != "API unreachable" {
			t.Errorf("last report = %q", last)
		}
		f.stop()

		// The API is not the expected one: nothing is sent.
		f.syncer.Access = good
		f.syncer.Access.CAFile = stranger.File("ca.pem")
		f.start()
		f.wait(sendEvery)
		f.want(1, 0, report{health.Unreachable, "certificate: API certificate refused"})
		f.stop()
		f.syncer.Access = good
		f.syncer.Access.Host = "other.example.test"
		f.syncer.failures = 0
		f.reports = nil // stopped
		f.start()
		f.wait(sendEvery)
		f.want(1, 0, report{health.Unreachable, "certificate: API certificate refused"})
		if n := len(f.api.Requests()); n != 0 {
			t.Errorf("%d requests received", n)
		}
	})
}

// A partial answer keeps the others, a rejection isolates one event.
func TestPartialAnswer(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.fill(4, 10)
		f.api.Fail(func(w http.ResponseWriter, _ *http.Request, _ http.HandlerFunc) {
			var list []uuid.UUID
			f.update(func(tx *sql.Tx) error {
				b, err := outbox.Next(f.t.Context(), tx, f.syncer.Probe, time.Now(), 4)
				list = ids(b)
				return err
			})
			ingesttest.Body(fmt.Sprintf(`{"schema_version":1,"accepted":[%q],"rejected":[{"id":%q,"code":"invalid"}]}`, list[2], list[0]))(w, nil, nil)
		})
		f.wait(sendEvery)
		f.want(2, 1, healthy)
		if n := len(f.api.Requests()); n != 1 {
			t.Errorf("%d requests: the API asked to wait", n)
		}
		f.wait(sendEvery)
		f.want(0, 1, healthy)
	})
}

func TestTooLarge(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.fill(3, 10)
		f.fill(1, 3000)
		f.fill(3, 10)
		refuse := func(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
			for _, e := range ingesttest.Batch(r).Events {
				if len(e.Data) > 2000 {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
			}
			next(w, r)
		}
		for range 20 {
			f.api.Fail(refuse)
		}
		f.wait(sendEvery + 10*time.Second)
		if c := f.counts(); c.Rejected != 1 {
			t.Errorf("queue = %+v, want the large event isolated", c)
		}
		f.wait(sendEvery)
		f.want(0, 1, healthy)
	})
	// An API that refuses everything does not empty the queue.
	simulate(t, false, func(f *fixture) {
		f.fill(10, 10)
		for range 100 {
			f.api.Fail(ingesttest.Status(413))
		}
		f.wait(sendEvery)
		if c := f.counts(); c.Rejected > 4 || c.Pending < 6 {
			t.Errorf("queue = %+v", c)
		}
	})
}

// A database restored from a backup uses numbers again: a new stream and a
// full snapshot repair what the API knows.
func TestStreamConflict(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		save := func(macs ...string) {
			t.Helper()
			f.update(func(tx *sql.Tx) error {
				now := time.Now()
				c := outbox.Change{RecentAfter: 15 * time.Minute, Health: health.Snapshot{Service: health.Service{StartedAt: now, Heartbeat: now}}}
				for _, mac := range macs {
					r, err := inventory.Apply(f.t.Context(), tx, inventory.Observation{Source: "arp", Kind: inventory.Presence, ObservedAt: now.UTC(), Segment: "eth0",
						MAC: mac, IPs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}})
					if err != nil {
						return err
					}
					c.Touched = append(c.Touched, r.Device)
				}
				return outbox.Record(f.t.Context(), tx, c)
			})
		}
		save("00:11:22:00:00:01")
		f.wait(sendEvery)
		f.want(0, 0, healthy)
		f.update(func(tx *sql.Tx) error { // what a restoration does to the numbers
			_, err := tx.Exec("DELETE FROM sqlite_sequence WHERE name = 'outbox'")
			return err
		})
		save("00:11:22:00:00:02")
		f.api.Requests()
		time.Sleep(f.syncer.untilSlot() + 2*time.Second)
		synctest.Wait()
		if last := f.last(); last.cause != "http_409: numbers already used, new stream (409)" {
			t.Fatalf("last report = %q", last)
		}
		save()
		f.wait(sendEvery)
		f.want(0, 0, healthy)
		list := f.api.Requests()
		if len(list) < 2 || list[0].Batch.Stream == list[1].Batch.Stream {
			t.Errorf("%d requests, the stream did not change", len(list))
		}
		f.api.View(func(r *ingesttest.Receiver) {
			if len(r.Devices) != 2 {
				t.Errorf("%d devices known, want 2", len(r.Devices))
			}
		})
	})
}

func TestTransportError(t *testing.T) {
	simulate(t, false, func(f *fixture) {
		f.stop()
		f.syncer.Dial = func(context.Context, string, string) (net.Conn, error) {
			return nil, &TransportError{State: health.Denied, Code: health.CauseNotEnrolled, Cause: "probe not enrolled"}
		}
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
		f.start()
		f.fill(1, 10)
		f.wait(sendEvery)
		f.want(1, 0, report{health.Denied, "not_enrolled: probe not enrolled"})
	})
}

func TestCredentialFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	valid := write("valid", ingesttest.Token+"\n", 0o600)
	open := write("open", ingesttest.Token, 0o640)
	short := write("short", "secret-court", 0o600)
	two := write("two", ingesttest.Token+"\r\nX-Injected: 1", 0o600)
	for name, a := range map[string]Access{
		"missing": {TokenFile: filepath.Join(dir, "none")}, "directory": {TokenFile: dir}, "open": {TokenFile: open}, "short": {TokenFile: short},
		"injection": {TokenFile: two}, "too long": {TokenFile: write("long", strings.Repeat("a", 64<<10+1), 0o600)},
		"authority": {TokenFile: valid, CAFile: short}, "certificate": {ClientCert: valid, ClientKey: valid},
	} {
		if _, err := a.load(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret-court") || strings.Contains(err.Error(), ingesttest.Token) {
			t.Errorf("%s: the error quotes the secret: %v", name, err)
		}
	}
	if c, err := (Access{}).load(); err != nil || c.token != "" || c.certificate != nil {
		t.Errorf("no credentials: %v", err)
	}
	if c, err := (Access{TokenFile: valid}).load(); err != nil || c.token != ingesttest.Token {
		t.Errorf("token = %q, %v", c.token, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if _, err := (Access{TokenFile: open}).load(); err != nil {
		t.Errorf("systemd credential: %v", err)
	}
}

// TestFirstContact does not wait for the slot while the probe must enrol.
func TestFirstContact(t *testing.T) {
	simulate(t, false, func(f *fixture) {
		f.stop()
		var calls atomic.Int32
		var approved atomic.Bool
		f.syncer.Enroll = func(context.Context) error {
			if calls.Add(1); approved.Load() {
				return nil
			}
			return &TransportError{State: health.Denied, Code: health.CauseApproval, Cause: "waiting in the console"}
		}
		f.fill(1, 1)
		f.start()
		f.wait(time.Second)
		f.want(1, 0, report{health.Denied, "approval: waiting in the console"})
		if n := calls.Load(); n != 1 {
			t.Errorf("%d attempts at once", n)
		}
		// A person is at work: no growing delay.
		f.wait(20 * time.Minute)
		if n := calls.Load(); n < 20 || n > 45 {
			t.Errorf("%d attempts in 20 min", n)
		}
		approved.Store(true)
		f.wait(time.Minute + firstSend + 2*time.Second)
		f.want(0, 0, healthy)
		// Then the normal pace, without enrolling again.
		before := calls.Load()
		f.fill(1, 1)
		f.wait(sendEvery + 2*time.Second)
		f.want(0, 0, healthy)
		if calls.Load() != before {
			t.Error("enrolled again")
		}
	})
}
