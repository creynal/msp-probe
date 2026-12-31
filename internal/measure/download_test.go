package measure

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/health"
)

func TestRate(t *testing.T) {
	for _, tt := range []struct {
		bytes int64
		d     time.Duration
		want  float64
	}{{12_500_000, time.Second, 100}, {1_000_000, 8 * time.Second, 1}, {125_000, 500 * ms, 2}, {50_000_000, 10 * time.Second, 40}} {
		if got := rate(tt.bytes, tt.d); math.Abs(got-tt.want) > 1e-9 {
			t.Errorf("%d bytes in %v: %v Mbit/s, want %v", tt.bytes, tt.d, got, tt.want)
		}
	}
}

func TestDownload(t *testing.T) {
	const chunk = 100_000
	var mu sync.Mutex
	visited := make(map[string]int)
	stop := func() {} // called by the server in the middle of a transfer
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		visited[r.URL.Path]++
		interrupt := stop
		mu.Unlock()
		send := func(chunks int, pause time.Duration) {
			for range chunks {
				if _, err := w.Write(make([]byte, chunk)); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				time.Sleep(pause)
			}
		}
		switch r.URL.Path {
		case "/file":
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader(strings.Repeat("x", 3_000_000)))
		case "/whole":
			send(6, 50*ms)
		case "/endless": // ignores the range
			for r.Context().Err() == nil {
				send(1, ms)
			}
		case "/slow":
			for r.Context().Err() == nil {
				send(1, 100*ms)
			}
		case "/stalled":
			send(1, 0)
			<-r.Context().Done()
		case "/trickle":
			w.Write([]byte("0123456789"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/mute":
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/silent":
			<-r.Context().Done()
		case "/cut":
			send(3, 100*ms)
			panic(http.ErrAbortHandler)
		case "/nothing":
			w.(http.Flusher).Flush()
			time.Sleep(300 * ms)
			panic(http.ErrAbortHandler)
		case "/unanswered":
			interrupt()
			<-r.Context().Done()
		case "/short":
			w.Header().Set("Content-Length", "1000000")
			send(3, 100*ms)
		case "/small":
			send(1, 0)
		case "/empty":
		case "/stop":
			send(3, 100*ms)
			interrupt()
			<-r.Context().Done()
		case "/redirect":
			http.Redirect(w, r, "/followed", http.StatusFound)
		case "/503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/age":
			w.Header().Set("Age", "12")
			send(3, 100*ms)
		case "/hit":
			w.Header().Set("X-Cache", "MISS from a, HIT from b")
			send(3, 100*ms)
		case "/miss":
			w.Header().Set("Age", "0")
			w.Header().Set("X-Cache", "MISS")
			send(3, 100*ms)
		case "/request":
			if r.Header.Get("Range") != "bytes=0-999999" || r.Header.Get("Accept-Encoding") != "identity" || r.Method != http.MethodGet ||
				r.Header.Get("Cookie")+r.Header.Get("Authorization") != "" {
				t.Errorf("request = %v", r.Header)
			}
		}
	})
	s := httptest.NewUnstartedServer(handler)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	closed := httptest.NewTLSServer(handler)
	closed.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	p := &Prober{Allow: anywhere, Roots: roots}
	target := func(path string) DownloadTarget {
		return DownloadTarget{Name: "a", Path: "internet", URL: s.URL + path, MaxBytes: 1_000_000, MaxDuration: 700 * ms}
	}

	t.Setenv("HTTPS_PROXY", "http://192.0.2.1:3128") // must be ignored
	t.Run("results", func(t *testing.T) {
		for path, want := range map[string]struct {
			bytes  int64 // -1: any, but some
			end    string
			cause  string
			rate   bool
			cached bool
		}{
			"/whole":    {600_000, EndContent, "", true, false},
			"/slow":     {-1, EndDuration, "", true, false},
			"/stalled":  {chunk, EndDuration, "", true, false},
			"/trickle":  {10, EndDuration, "", true, false},
			"/mute":     {0, EndDuration, CauseTimeout, false, false},
			"/cut":      {-1, EndInterrupted, CauseInterrupted, true, false},
			"/nothing":  {0, EndInterrupted, CauseInterrupted, false, false}, // no rate, rather than zero
			"/short":    {3 * chunk, EndInterrupted, CauseInterrupted, true, false},
			"/small":    {chunk, EndContent, CauseTooShort, false, false},
			"/empty":    {0, EndContent, CauseEmpty, false, false},
			"/request":  {0, EndContent, CauseEmpty, false, false},
			"/redirect": {0, "", "http_302", false, false},
			"/503":      {0, "", "http_503", false, false},
			"/age":      {3 * chunk, EndContent, "", true, true},
			"/hit":      {3 * chunk, EndContent, "", true, true},
			"/miss":     {3 * chunk, EndContent, "", true, false},
		} {
			t.Run(path, func(t *testing.T) {
				t.Parallel()
				start := time.Now()
				d := p.Download(t.Context(), target(path))
				if d.Bytes != want.bytes && (want.bytes >= 0 || d.Bytes <= 0) || d.End != want.end || d.Cause != want.cause || (d.Rate != nil) != want.rate ||
					d.Cached != want.cached || !d.sent || d.Target != "a" || d.Path != "internet" || d.URL != s.URL+path {
					t.Errorf("%+v, want %+v", d, want)
				}
				if d.Rate != nil {
					if *d.Rate <= 0 {
						t.Errorf("rate %v for %d bytes: zero is not a rate", *d.Rate, d.Bytes)
					}
					// The duration is rounded to the millisecond.
					if formula := float64(d.Bytes) * 8 / (float64(d.DurationMS) / 1000) / 1e6; math.Abs(*d.Rate-formula) > formula/100+0.001 {
						t.Errorf("rate %v, want %v", *d.Rate, formula)
					}
				}
				if d.End == EndDuration && (d.DurationMS < 700 || time.Since(start) > 3*time.Second) {
					t.Errorf("limit of 700 ms: %d ms", d.DurationMS)
				}
			})
		}
	})
	if visited["/followed"] != 0 {
		t.Error("redirect followed")
	}

	// The limit of bytes, with a server that honors the range or does not.
	for _, path := range []string{"/file", "/endless"} {
		if d := p.Download(t.Context(), target(path)); d.Bytes != 1_000_000 || d.End != EndBytes {
			t.Errorf("%s: %+v", path, d)
		}
	}
	whole := target("/file")
	whole.MaxBytes = 4_000_000
	if d := p.Download(t.Context(), whole); d.Bytes != 3_000_000 || d.End != EndContent {
		t.Errorf("file shorter than the limit: %+v", d)
	}

	// The probe stops during a transfer: what was received still counts.
	ctx, cancel := context.WithCancel(t.Context())
	mu.Lock()
	stop = cancel
	mu.Unlock()
	if d := p.Download(ctx, target("/stop")); d.Bytes == 0 || d.End != EndInterrupted || d.Cause != CauseStopped || !d.sent {
		t.Errorf("stopped: %+v", d)
	}

	ctx, cancel = context.WithCancel(t.Context())
	mu.Lock()
	stop = cancel
	mu.Unlock()
	if d := p.Download(ctx, target("/unanswered")); d.Bytes != 0 || d.End != "" || d.Cause != CauseStopped || !d.sent {
		t.Errorf("stopped before the answer: %+v", d)
	}

	unreachable := target("/file")
	unreachable.URL = closed.URL
	if d := p.Download(t.Context(), unreachable); d.Cause != CauseRefused || !d.sent || d.End != "" {
		t.Errorf("closed port: %+v", d)
	}
	if d := (&Prober{Allow: anywhere, Roots: x509.NewCertPool()}).Download(t.Context(), target("/file")); d.Cause != CauseCertificate || d.Bytes != 0 {
		t.Errorf("unknown authority: %+v", d)
	}
	plain := target("/file")
	plain.URL = strings.Replace(plain.URL, "https", "http", 1)
	if d := p.Download(t.Context(), plain); d.Cause != CauseLocal || d.sent {
		t.Errorf("plain HTTP: %+v", d)
	}
	absent := target("/file")
	absent.Interface = "absent0"
	if d := p.Download(t.Context(), absent); d.Cause != CauseInterface || d.sent {
		t.Errorf("absent interface: %+v", d)
	}
	p.Allow = func(l Link, _ netip.Addr) bool { return l.Path != "internet" }
	if d := p.Download(t.Context(), target("/file")); d.Cause != CauseForbidden || d.sent {
		t.Errorf("forbidden: %+v", d)
	}
}

// A server that accepts and never answers is given up after ten seconds.
func TestDownloadSetup(t *testing.T) {
	t.Parallel()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	s := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	p := &Prober{Allow: anywhere, Roots: roots}
	var tests sync.WaitGroup
	for name, url := range map[string]string{"no TLS": "https://" + silent.Addr().String(), "no headers": s.URL} {
		tests.Go(func() {
			start := time.Now()
			d := p.Download(t.Context(), DownloadTarget{URL: url, MaxBytes: 1000, MaxDuration: time.Minute})
			if d.Cause != CauseTimeout || !d.sent || d.End != "" || time.Since(start) < 9*time.Second || time.Since(start) > 15*time.Second {
				t.Errorf("%s: %+v after %v", name, d, time.Since(start))
			}
		})
	}
	tests.Wait()
}

// schedule records what a downloader does on a simulated clock.
type schedule struct {
	Downloader
	mu      sync.Mutex
	shift   time.Duration // of the clock
	tests   []string
	at      []time.Time
	running int
	result  func(name string) Download
	saved   []Download
	reports []string
	start   time.Time
}

func newSchedule(targets ...DownloadTarget) *schedule {
	s := &schedule{start: time.Now(), result: func(string) Download { return Download{Bytes: 1, sent: true} }}
	s.Downloader = Downloader{Targets: targets, Log: slog.New(slog.DiscardHandler), random: func(time.Duration) time.Duration { return 0 },
		Last: func(context.Context) (map[string]Download, error) { return nil, nil },
		Now: func() time.Time {
			s.mu.Lock()
			defer s.mu.Unlock()
			return time.Now().Add(s.shift)
		},
		Test: func(ctx context.Context, d DownloadTarget) Download {
			s.mu.Lock()
			s.tests, s.at = append(s.tests, d.Name), append(s.at, time.Now())
			s.running++
			if s.running > 1 {
				panic("two tests at once")
			}
			r := s.result(d.Name)
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				r = Download{Cause: CauseStopped, sent: true}
			case <-time.After(10 * time.Second):
			}
			s.mu.Lock()
			s.running--
			s.mu.Unlock()
			r.Target, r.URL = d.Name, d.URL
			return r
		}}
	return s
}

func (s *schedule) Download(d Download) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saved = append(s.saved, d)
}

func (s *schedule) Report(name string, state health.State, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		state = health.Healthy
	}
	s.reports = append(s.reports, name+" "+string(state))
}

func (s *schedule) run(t *testing.T, d time.Duration) {
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	s.Run(ctx, s)
}

func TestDownloadSchedule(t *testing.T) {
	daily := func(name string) DownloadTarget {
		return DownloadTarget{Name: name, URL: "https://" + name, Every: 24 * time.Hour}
	}
	dates := func(s *schedule) (out []time.Duration) {
		for _, at := range s.at {
			out = append(out, at.Sub(s.start))
		}
		return out
	}
	same := func(t *testing.T, got []time.Duration, want ...time.Duration) {
		t.Helper()
		ok := len(got) == len(want)
		for i := range want {
			ok = ok && got[i] >= want[i] && got[i] <= want[i]+time.Minute
		}
		if !ok {
			t.Errorf("tests after %v, want %v", got, want)
		}
	}
	const day = 24 * time.Hour
	last := func(s *schedule, d Download) {
		s.Last = func(context.Context) (map[string]Download, error) { return map[string]Download{"a": d}, nil }
	}
	for name, test := range map[string]func(t *testing.T){
		"one at a time": func(t *testing.T) {
			s := newSchedule(daily("a"), daily("b"))
			s.run(t, 49*time.Hour)
			same(t, dates(s), firstDelay, firstDelay, day+firstDelay, day+firstDelay, 2*day+firstDelay, 2*day+firstDelay)
			if strings.Join(s.tests, "") != "ababab" || len(s.saved) != 6 || s.saved[0].At.Sub(s.start) != firstDelay || s.reports[0] != "throughput:a healthy" {
				t.Errorf("%v, %+v, %v", s.tests, s.saved, s.reports)
			}
		},
		"restart": func(t *testing.T) {
			s := newSchedule(daily("a"))
			last(s, Download{URL: "https://a", Bytes: 1, At: s.start.Add(-time.Hour)})
			s.run(t, 25*time.Hour)
			same(t, dates(s), 23*time.Hour)
		},
		"overdue": func(t *testing.T) {
			s := newSchedule(daily("a"))
			last(s, Download{URL: "https://a", Bytes: 1, At: s.start.Add(-3 * day)})
			s.run(t, time.Hour)
			same(t, dates(s), firstDelay)
		},
		"another file": func(t *testing.T) {
			s := newSchedule(daily("a"))
			last(s, Download{URL: "https://other", Bytes: 1, At: s.start.Add(-time.Hour)})
			s.run(t, time.Hour)
			same(t, dates(s), firstDelay)
		},
		"nothing received": func(t *testing.T) {
			s := newSchedule(daily("a"))
			last(s, Download{URL: "https://a", At: s.start.Add(-time.Hour)})
			s.run(t, time.Hour)
			same(t, dates(s), firstDelay)
		},
		"date in the future": func(t *testing.T) {
			s := newSchedule(daily("a"))
			last(s, Download{URL: "https://a", Bytes: 1, At: s.start.Add(30 * day)})
			s.run(t, time.Hour)
			same(t, dates(s), firstDelay)
		},
		"unreadable history": func(t *testing.T) {
			s := newSchedule(daily("a"))
			s.Last = func(context.Context) (map[string]Download, error) { return nil, errors.New("x") }
			s.run(t, time.Hour)
			same(t, dates(s), firstDelay)
		},
		"spread": func(t *testing.T) {
			s := newSchedule(daily("a"))
			s.random = func(d time.Duration) time.Duration { return d - 1 }
			s.run(t, 2*time.Hour)
			same(t, dates(s), 65*time.Minute-1) // as documented
		},
		"local problem": func(t *testing.T) {
			s := newSchedule(daily("a"))
			s.result = func(string) Download {
				if len(s.tests) < 3 {
					return Download{Cause: CauseInterface}
				}
				return Download{sent: true, Cause: "http_503"} // the target answered: a result
			}
			s.run(t, 20*time.Hour)
			same(t, dates(s), firstDelay, firstDelay+downloadRetry, firstDelay+2*downloadRetry)
			if got := strings.Join(s.reports, ","); got != "throughput:a unreachable,throughput:a unreachable,throughput:a healthy" {
				t.Errorf("reports = %s", got)
			}
		},
		"permission": func(t *testing.T) {
			s := newSchedule(daily("a"))
			s.result = func(string) Download { return Download{Cause: CausePermission} }
			s.run(t, 10*time.Minute)
			if got := strings.Join(s.reports, ","); got != "throughput:a denied" {
				t.Errorf("reports = %s", got)
			}
		},
		"stopped": func(t *testing.T) {
			s := newSchedule(daily("a"))
			s.run(t, firstDelay+5*time.Second)
			if len(s.saved) != 1 || s.saved[0].Cause != CauseStopped || len(s.reports) != 0 {
				t.Errorf("%+v, %v", s.saved, s.reports)
			}
		},
		"clock set back": func(t *testing.T) {
			s := newSchedule(daily("a"))
			time.AfterFunc(time.Hour, func() { s.mu.Lock(); s.shift = -365 * day; s.mu.Unlock() })
			s.run(t, 26*time.Hour)
			same(t, dates(s), firstDelay, time.Hour+day)
		},
	} {
		t.Run(name, func(t *testing.T) { synctest.Test(t, test) })
	}
}
