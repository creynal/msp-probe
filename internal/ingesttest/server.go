package ingesttest

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/outbox"
)

// Host is the only name in the certificate of the server.
const Host = "ingest.example.test"

// Token is accepted unless the server requires client certificates.
const Token = "synthetic-token-for-tests"

// Customer and Site are the only slugs that the server knows.
const (
	Customer = "acme"
	Site     = "headquarters"
)

const maxBody = 2 << 20

// T is the part of testing.TB used here, so that a laboratory can also run
// the server.
type T interface {
	Helper()
	Fatal(args ...any)
	TempDir() string
	Cleanup(fn func())
}

// Server is a local API with programmable failures. Unless it is
// given a listener, it is reachable only through Dial, on memory pipes: no
// test can leave the process.
type Server struct {
	*Receiver // guarded by mu

	mu       sync.Mutex
	faults   []Fault
	requests []Request
	conns    chan net.Conn
	closed   chan struct{}

	host      string
	dir       string
	authority *x509.Certificate
	key       *ecdsa.PrivateKey
	clients   bool
	identify  func(*http.Request) bool // guarded by mu
}

// Request is what the server saw, whatever it answered.
type Request struct {
	At      time.Time
	Address string // as asked to the dialer
	Batch   outbox.Batch
}

// Fault replaces the answer to one request. Calling next processes it.
type Fault func(w http.ResponseWriter, r *http.Request, next http.HandlerFunc)

// Status answers without processing. Headers are given as key, value.
func Status(code int, headers ...string) Fault {
	return func(w http.ResponseWriter, _ *http.Request, _ http.HandlerFunc) {
		for i := 0; i < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(code)
	}
}

// Body answers a success with an arbitrary content, without processing.
func Body(text string) Fault {
	return func(w http.ResponseWriter, _ *http.Request, _ http.HandlerFunc) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, text)
	}
}

// Cut processes the request, then drops the connection without an answer.
func Cut(_ http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	next(discard{}, r)
	panic(http.ErrAbortHandler)
}

type discard struct{}

func (discard) Header() http.Header         { return http.Header{} }
func (discard) Write(b []byte) (int, error) { return len(b), nil }
func (discard) WriteHeader(int)             {}

// NewServer starts a server for one probe, reachable through Dial. With
// clients, it authenticates certificates instead of Token.
func NewServer(t T, probe uuid.UUID, clients bool) *Server {
	t.Helper()
	return Serve(t, probe, clients, Host, nil)
}

// Serve starts a server under another name, on a listener if not nil.
func Serve(t T, probe uuid.UUID, clients bool, host string, listener net.Listener) *Server {
	t.Helper()
	s := &Server{Receiver: New(probe), host: host, conns: make(chan net.Conn), closed: make(chan struct{}), dir: t.TempDir(), clients: clients}
	var err error
	if s.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	s.authority = &x509.Certificate{Subject: pkix.Name{CommonName: "authority"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	s.write(t, "ca.pem", 0o644, s.sign(t, s.authority, &s.key.PublicKey))
	s.write(t, "token", 0o600, []byte(Token+"\n"))
	server := http.Server{Handler: http.HandlerFunc(s.serve), ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			p, _ := c.(*tls.Conn).NetConn().(pipe)
			return context.WithValue(ctx, addressKey{}, p.address)
		},
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{s.Issue(t, "server", host)}}}
	if clients {
		pool := x509.NewCertPool()
		pool.AddCert(s.authority)
		server.TLSConfig.ClientAuth, server.TLSConfig.ClientCAs = tls.RequireAndVerifyClientCert, pool
	}
	if listener == nil {
		listener = s
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.ServeTLS(listener, "", "")
	}()
	t.Cleanup(func() {
		server.Close()
		<-done
	})
	return s
}

// Identify recognizes the probe by its connection instead of Token: fn tells
// whether it comes from one. No credentials are then expected.
func (s *Server) Identify(fn func(r *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identify = fn
}

// File returns the path of ca.pem, token, or of an issued certificate:
// name.pem and name.key.
func (s *Server) File(name string) string { return filepath.Join(s.dir, name) }

func (s *Server) write(t T, name string, mode os.FileMode, data []byte) {
	t.Helper()
	if err := os.WriteFile(s.File(name), data, mode); err != nil {
		t.Fatal(err)
	}
}

// Issue writes a certificate signed by the authority of the server.
func (s *Server) Issue(t T, name, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := s.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, &key.PublicKey)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	s.write(t, name+".pem", 0o644, cert)
	s.write(t, name+".key", 0o600, private)
	pair, err := tls.X509KeyPair(cert, private)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func (s *Server) sign(t T, c *x509.Certificate, public *ecdsa.PublicKey) []byte {
	t.Helper()
	c.SerialNumber, c.NotBefore, c.NotAfter = big.NewInt(time.Now().UnixNano()), time.Now().Add(-time.Hour), time.Now().AddDate(1, 0, 0)
	der, err := x509.CreateCertificate(rand.Reader, c, s.authority, public, s.key)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsCA {
		if s.authority, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Fail queues faults for the next requests, one each.
func (s *Server) Fail(faults ...Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, faults...)
}

// Requests returns what was received since the last call.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.requests
	s.requests = nil
	return list
}

// View gives access to the receiver between two requests.
func (s *Server) View(fn func(r *Receiver)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.Receiver)
}

type pipe struct {
	net.Conn
	address string
}

type (
	addressKey struct{}
	batchKey   struct{}
)

// Batch lets a fault look at the content of its request.
func Batch(r *http.Request) outbox.Batch { return r.Context().Value(batchKey{}).(outbox.Batch) }

// Dial connects to the server, whatever the address.
func (s *Server) Dial(ctx context.Context, _, address string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case s.conns <- pipe{server, address}:
		return client, nil
	case <-s.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Accept implements net.Listener.
func (s *Server) Accept() (net.Conn, error) {
	select {
	case c := <-s.conns:
		return c, nil
	case <-s.closed:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
	default:
		close(s.closed)
	}
	return nil
}

// Addr implements net.Listener.
func (s *Server) Addr() net.Addr { return &net.UnixAddr{Name: "memory"} }

// serve does not hold the lock during a fault, which may last.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	batch, code := s.read(r)
	r = r.WithContext(context.WithValue(r.Context(), batchKey{}, batch))
	next := func(w http.ResponseWriter, _ *http.Request) {
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		if batch.Customer != Customer || batch.Site != Site {
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.mu.Lock()
		response, err := s.Receive(batch)
		s.mu.Unlock()
		if errors.Is(err, ErrStream) {
			w.WriteHeader(http.StatusConflict)
			return
		} else if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
	}
	s.mu.Lock()
	s.requests = append(s.requests, Request{At: time.Now(), Address: r.Context().Value(addressKey{}).(string), Batch: batch})
	var fault Fault
	if len(s.faults) > 0 {
		fault, s.faults = s.faults[0], s.faults[1:]
	}
	s.mu.Unlock()
	if fault == nil {
		next(w, r)
		return
	}
	fault(w, r, next)
}

// read applies the request rules of the contract.
func (s *Server) read(r *http.Request) (b outbox.Batch, code int) {
	h := r.Header
	s.mu.Lock()
	identify := s.identify
	s.mu.Unlock()
	if identify != nil {
		if h.Get("Authorization") != "" || !identify(r) {
			return b, http.StatusForbidden
		}
	} else if !s.clients && h.Get("Authorization") != "Bearer "+Token {
		return b, http.StatusUnauthorized
	}
	if r.Method != http.MethodPost || r.URL.String() != "/v1/probe/batches" || r.Host != s.host ||
		h.Get("Content-Type") != "application/json" || h.Get("Content-Encoding") != "gzip" {
		return b, http.StatusBadRequest
	}
	z, err := gzip.NewReader(r.Body)
	if err != nil {
		return b, http.StatusBadRequest
	}
	text, err := io.ReadAll(io.LimitReader(z, maxBody+1))
	if err != nil {
		return b, http.StatusBadRequest
	}
	if len(text) > maxBody {
		return b, http.StatusRequestEntityTooLarge
	}
	if Strict(text, &b) != nil || b.Customer == "" || b.Site == "" {
		return b, http.StatusBadRequest
	}
	return b, http.StatusOK
}
