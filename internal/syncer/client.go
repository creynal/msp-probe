// Package syncer empties the queue into the private API, over the only
// transport it is given. The contract is docs/ingestion.md.
package syncer

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/outbox"
)

const (
	batchPath      = "/v1/probe/batches"
	maxResponse    = 128 << 10
	maxHeader      = 16 << 10
	requestTimeout = time.Minute
	maxRetryAfter  = time.Hour
)

// Dialer opens connections to the API. It receives the host name: nothing
// else may resolve it, nor serve as a fallback.
type Dialer func(ctx context.Context, network, address string) (net.Conn, error)

// TransportError explains why the private transport is not available. The
// detail is only for the log.
type TransportError struct {
	State  health.State
	Code   string
	Cause  string
	Detail error
}

func (e *TransportError) Error() string { return e.Cause }
func (e *TransportError) Unwrap() error { return e.Detail }

type kind int

const (
	transient kind = iota // tried again later and later
	refused               // the credentials are not accepted
	malformed             // the API does not understand this probe
	conflict              // numbers already used in this stream
	tooLarge
)

// failure of a request. The cause is stable, so that the same failure is
// reported once; the detail is only for the log.
type failure struct {
	kind       kind
	state      health.State
	code       string
	cause      string
	retryAfter time.Duration // zero if the API does not say
	detail     error
}

func (f *failure) Error() string { return f.cause }
func (f *failure) Code() string  { return f.code }

// client serves one series of requests.
type client struct {
	url       string
	transport *http.Transport
	token     string
	hasCert   bool
	timeout   time.Duration
}

func newClient(host string, c credentials, dial Dialer) *client {
	conf := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots}
	if c.certificate != nil {
		conf.Certificates = []tls.Certificate{*c.certificate}
	}
	return &client{
		url: "https://" + host + batchPath, token: c.token, hasCert: c.certificate != nil, timeout: requestTimeout,
		// No proxy from the environment, and no transparent decompression
		// that would defeat the size limit.
		transport: &http.Transport{
			DialContext: dial, TLSClientConfig: conf, DisableCompression: true,
			MaxResponseHeaderBytes: maxHeader, MaxConnsPerHost: 1,
		},
	}
}

func (c *client) close() { c.transport.CloseIdleConnections() }

// send never follows a redirect, and only reads the body of a success.
func (c *client) send(ctx context.Context, b outbox.Batch) (outbox.Response, error) {
	var none outbox.Response
	text, err := json.Marshal(b)
	if err != nil {
		return none, err
	}
	var body bytes.Buffer
	z := gzip.NewWriter(&body)
	if _, err := z.Write(text); err != nil {
		return none, err
	}
	if err := z.Close(); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, &body)
	if err != nil {
		return none, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "probe")
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	// The transport alone does not follow redirects.
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		return none, c.unreachable(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return none, statusFailure(response)
	}
	if t, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || t != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return none, badResponse(errors.New("unexpected content type"))
	}
	text, err = io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return none, c.unreachable(err)
	}
	if len(text) > maxResponse {
		return none, badResponse(errors.New("response too large"))
	}
	r, err := outbox.ParseResponse(text)
	if err != nil {
		// Closing at the deadline may make the API end its response early.
		if ctx.Err() != nil {
			return none, c.unreachable(ctx.Err())
		}
		return none, badResponse(err)
	}
	return r, nil
}

func badResponse(err error) *failure {
	return &failure{state: health.Partial, code: health.CauseProtocol, cause: outbox.ErrResponse.Error(), detail: err}
}

func (c *client) unreachable(err error) *failure {
	f := &failure{state: health.Unreachable, code: health.CauseUnreachable, cause: "API unreachable", detail: err}
	var certificate *tls.CertificateVerificationError
	var op *net.OpError
	if e, ok := errors.AsType[*TransportError](err); ok {
		f.state, f.code, f.cause, f.detail = e.State, e.Code, e.Cause, e.Detail
		return f
	}
	switch {
	case errors.As(err, &certificate):
		f.code, f.cause = health.CauseCertificate, "API certificate refused"
	case c.hasCert && errors.As(err, &op) && op.Op == "remote error": // TLS alert
		f.kind, f.state, f.code, f.cause = refused, health.Denied, health.CauseCredentials, "probe certificate refused by the API"
	case errors.Is(err, context.DeadlineExceeded):
		f.code, f.cause = health.CauseTimeout, "no response from the API in time"
	}
	return f
}

func statusFailure(r *http.Response) *failure {
	code := strconv.Itoa(r.StatusCode)
	f := &failure{state: health.Partial, code: "http_" + code, cause: "HTTP " + code + " response from the API", detail: errors.New(r.Proto + " " + code)}
	switch {
	case r.StatusCode == http.StatusBadRequest:
		f.kind, f.cause = malformed, "batch refused by the API (400)"
	case r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden:
		f.kind, f.state, f.code, f.cause = refused, health.Denied, health.CauseCredentials, "authentication refused by the API ("+code+")"
	case r.StatusCode == http.StatusConflict:
		f.kind, f.cause = conflict, "numbers already used, new stream (409)"
	case r.StatusCode == http.StatusRequestEntityTooLarge:
		f.kind, f.cause = tooLarge, "event too large for the API (413)"
	case r.StatusCode == http.StatusTooManyRequests || r.StatusCode == http.StatusServiceUnavailable:
		f.state, f.retryAfter = health.Unreachable, retryAfter(r.Header.Get("Retry-After"))
		switch {
		case r.StatusCode != http.StatusServiceUnavailable:
		case f.retryAfter > 0: // by contract, only while a person must act
			f.state, f.code, f.cause = health.Pending, health.CauseApproval, "waiting for approval of the probe, customer and site in the API (503)"
		default:
			f.cause = "API unavailable (503)"
		}
	case r.StatusCode >= 500:
		f.state = health.Unreachable
	case r.StatusCode >= 300 && r.StatusCode < 400:
		f.code, f.cause = health.CauseRedirect, "redirect refused"
	}
	return f
}

// retryAfter reads a number of seconds or a date, relative to the clock of
// this probe.
func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var wait time.Duration
	if n, err := strconv.ParseUint(v, 10, 64); err == nil {
		wait = time.Duration(min(n, uint64(maxRetryAfter/time.Second))) * time.Second
	} else if errors.Is(err, strconv.ErrRange) {
		wait = maxRetryAfter
	} else if at, err := http.ParseTime(v); err == nil {
		wait = time.Until(at)
	} else {
		return 0
	}
	return min(max(wait, minBackoff), maxRetryAfter)
}
