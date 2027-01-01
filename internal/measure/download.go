package measure

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DownloadTarget is a file to download from time to time.
type DownloadTarget struct {
	Name        string
	Path        string // expected path, for the reader
	URL         string
	Interface   string // the only one allowed, or "" to follow the routes
	Every       time.Duration
	MaxBytes    int64
	MaxDuration time.Duration // of the transfer, once the answer has begun
	// Active tells when a test may begin, in steps of five minutes; nil: always.
	Active func(time.Time) bool
}

// Ends of a transfer. They are stored: never rename one.
const (
	EndContent     = "content"      // the whole file was received
	EndBytes       = "max_bytes"    // the limit was reached, as expected
	EndDuration    = "max_duration" // same
	EndInterrupted = "interrupted"  // see the cause
)

// Causes specific to downloads.
const (
	CauseInterrupted = "interrupted" // the server ended before the end
	CauseStopped     = "stopped"     // the probe was stopping
	CauseTooShort    = "too_short"   // the file is too small to tell a rate
	CauseEmpty       = "empty"
)

// Download is the result of one test. The rate is what an application
// observed, not the capacity of the link.
type Download struct {
	Target     string    `json:"target"` // name in the configuration
	Path       string    `json:"path"`
	URL        string    `json:"url"`
	At         time.Time `json:"at"`
	Bytes      int64     `json:"bytes"`
	DurationMS int64     `json:"duration_ms"`
	Rate       *float64  `json:"mbit_s,omitempty"` // absent when unknown, never zero
	End        string    `json:"end,omitempty"`    // absent if no content was expected
	Cause      string    `json:"cause,omitempty"`
	Cached     bool      `json:"cached"` // said by an intermediate: the path may be shorter

	sent bool
}

const (
	setupTimeout = 10 * time.Second // until the headers of the answer
	// minTransfer is long enough to tell a rate: what was already received
	// with the headers no longer matters.
	minTransfer = 200 * time.Millisecond
)

// rate converts bytes to megabits per second, in powers of ten.
func rate(bytes int64, d time.Duration) float64 {
	return float64(bytes) * 8 / d.Seconds() / 1e6
}

// Download reads a file without keeping it, within the limits of the target.
func (p *Prober) Download(ctx context.Context, t DownloadTarget) Download {
	d := Download{Target: t.Name, Path: t.Path, URL: t.URL}
	fail := func(err error) Download {
		if ctx.Err() != nil {
			d.Cause, d.sent = CauseStopped, true // unknown: assume the worst
			return d
		}
		r := classify(err)
		d.Cause, d.sent = r.Cause, r.Outcome != NotSent
		return d
	}
	own, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	setup := time.AfterFunc(setupTimeout, func() { cancel(context.DeadlineExceeded) })
	defer setup.Stop()
	dialing, done := context.WithTimeout(own, setupTimeout)
	defer done()
	client, closeIdle := p.client(dialing, Link{Name: t.Name, Path: t.Path, Protocol: HTTPS, Target: t.URL, Interface: t.Interface})
	defer closeIdle()
	request, err := http.NewRequestWithContext(own, http.MethodGet, t.URL, nil)
	if err != nil || request.URL.Scheme != "https" {
		return fail(notSent(CauseLocal))
	}
	request.Header.Set("User-Agent", "probe")
	request.Header.Set("Accept-Encoding", "identity") // zeros would compress well
	request.Header.Set("Cache-Control", "no-cache")
	// Closing the connection at the limit is not enough: megabytes would
	// already be on their way.
	request.Header.Set("Range", "bytes=0-"+strconv.FormatInt(t.MaxBytes-1, 10))
	response, err := client.Do(request)
	if err == nil && !setup.Stop() {
		response.Body.Close()
		err = context.DeadlineExceeded
	}
	if err != nil {
		if errors.Is(context.Cause(own), context.DeadlineExceeded) {
			err = context.DeadlineExceeded
		}
		return fail(err)
	}
	defer response.Body.Close()
	d.sent = true
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusPartialContent {
		d.Cause = fmt.Sprintf("http_%d", response.StatusCode)
		return d
	}
	d.Cached = cached(response.Header)

	start := time.Now()
	limit := time.AfterFunc(t.MaxDuration, func() { cancel(nil) })
	defer limit.Stop()
	d.Bytes, err = io.CopyBuffer(struct{ io.Writer }{io.Discard}, io.LimitReader(response.Body, t.MaxBytes), make([]byte, 64<<10))
	elapsed := time.Since(start)
	limited := !limit.Stop()
	d.DurationMS = elapsed.Milliseconds()
	switch {
	case d.Bytes == t.MaxBytes:
		d.End = EndBytes
	// Before looking at the error: closing the connection may make the server
	// end properly, as if that were the whole file.
	case ctx.Err() != nil:
		d.End, d.Cause = EndInterrupted, CauseStopped
	case limited:
		d.End = EndDuration
	case err == nil:
		d.End = EndContent
	default:
		d.End, d.Cause = EndInterrupted, classify(err).Cause
		if d.Cause == CauseProtocol {
			d.Cause = CauseInterrupted
		}
	}
	switch {
	case d.Bytes == 0 && d.Cause == "":
		if d.Cause = CauseEmpty; d.End == EndDuration {
			d.Cause = CauseTimeout
		}
	case d.Bytes > 0 && elapsed >= minTransfer:
		v := math.Round(rate(d.Bytes, elapsed)*1000) / 1000
		if v == 0 {
			v = rate(d.Bytes, elapsed) // slow, but not zero
		}
		d.Rate = &v
	case d.Cause == "":
		d.Cause = CauseTooShort
	}
	return d
}

// client makes one new connection, by the configured path and nowhere else.
func (p *Prober) client(dialing context.Context, l Link) (*http.Client, func()) {
	transport := &http.Transport{
		Proxy:                  nil, // the path must be the one configured
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        &tls.Config{RootCAs: p.Roots, MinVersion: tls.VersionTLS12},
		// The context given by net/http has neither deadline nor end.
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			return p.dialName(dialing, l, address)
		},
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		transport.CloseIdleConnections
}

func cached(h http.Header) bool {
	if age, err := strconv.Atoi(h.Get("Age")); err == nil && age > 0 {
		return true
	}
	for _, name := range []string{"X-Cache", "Cache-Status", "Cf-Cache-Status"} {
		if strings.Contains(strings.ToLower(strings.Join(h.Values(name), ",")), "hit") {
			return true
		}
	}
	return false
}

// SaveDownloads stores results inside the caller's transaction.
func SaveDownloads(ctx context.Context, tx *sql.Tx, list []Download) error {
	for _, d := range list {
		text, err := json.Marshal(d)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO throughput_metrics (target, at, data) VALUES (?, ?, ?)",
			d.Target, d.At.UnixMilli(), string(text)); err != nil {
			return err
		}
	}
	return nil
}

// LatestDownloads returns the last result saved for each target name.
func LatestDownloads(ctx context.Context, tx *sql.Tx) (map[string]Download, error) {
	rows, err := tx.QueryContext(ctx, "SELECT data FROM throughput_metrics WHERE id IN (SELECT max(id) FROM throughput_metrics GROUP BY target)")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := make(map[string]Download)
	for rows.Next() {
		var text []byte
		var d Download
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(text, &d); err != nil {
			return nil, err
		}
		latest[d.Target] = d
	}
	return latest, rows.Err()
}
