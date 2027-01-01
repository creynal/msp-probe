package tailnet

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/syncer"
)

const (
	testKey = "tskey-auth-synthetic"
	domain  = "lab.ts.net"
)

func startRelay(t *testing.T) *tailcfg.DERPMap {
	t.Helper()
	relay := derpserver.New(key.NewNode(), logger.Discard)
	server := httptest.NewUnstartedServer(derpserver.Handler(relay))
	server.Config.ErrorLog = logger.StdLogger(logger.Discard)
	server.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler)) // HTTP/1 only
	server.StartTLS()
	stun, stopSTUN := stuntest.Serve(t)
	t.Cleanup(func() {
		server.CloseClientConnections()
		server.Close()
		relay.Close()
		stopSTUN()
	})
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", STUNPort: stun.Port, STUNTestIP: "127.0.0.1",
		DERPPort: server.Listener.Addr().(*net.TCPAddr).Port, InsecureForTests: true,
	}}}}}
}

// startControl runs a coordination server and a relay on the loopback. Its
// policy allows everything: what is refused is refused by the probe.
func startControl(t *testing.T) *testcontrol.Server {
	t.Helper()
	netns.SetEnabled(false)
	control := &testcontrol.Server{
		DERPMap: startRelay(t), DNSConfig: &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: domain, RequireAuthKey: testKey, TagOwners: map[string][]string{}, Logf: logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	t.Cleanup(control.HTTPTestServer.Close)
	return control
}

func startNode(t *testing.T, control *testcontrol.Server, name string) (*tsnet.Server, netip.Addr) {
	t.Helper()
	s := &tsnet.Server{Dir: t.TempDir(), Hostname: name, AuthKey: testKey, ControlURL: control.BaseURL(), AdvertiseTags: []string{"tag:ingest"}, UserLogf: logger.Discard}
	t.Cleanup(func() { s.Close() })
	status, err := s.Up(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s, status.TailscaleIPs[0]
}

func newTransport(t *testing.T, control *testcontrol.Server, dir string) *Transport {
	p := &Transport{StateDir: dir, Hostname: "probe-" + filepath.Base(dir), Log: slog.New(slog.DiscardHandler), controlURL: control.BaseURL()}
	t.Cleanup(p.Close)
	return p
}

func putKey(t *testing.T, dir, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, KeyFile), []byte(text+"\n"), mode); err != nil {
		t.Fatal(err)
	}
}

func dial(t *testing.T, p *Transport, address string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := p.Dial(ctx, "tcp", address)
	if err != nil {
		if e, ok := errors.AsType[*syncer.TransportError](err); ok {
			t.Logf("%s: %s (%v)", address, e.Cause, e.Detail)
		}
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	text, err := io.ReadAll(conn)
	return string(text), err
}

func wantFailure(t *testing.T, err error, state health.State, code, cause string) {
	t.Helper()
	e, ok := errors.AsType[*syncer.TransportError](err)
	if !ok || e.State != state || e.Code != code || !strings.Contains(e.Cause, cause) {
		t.Errorf("err = %v, want %s, %s, %q", err, state, code, cause)
	}
}

func TestPrivateTransport(t *testing.T) {
	control := startControl(t)
	api, _ := startNode(t, control, "ingest")
	listener, err := api.Listen("tcp", ":443")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "bonjour")
			conn.Close()
		}
	}()
	const target = "ingest." + domain + ":443"
	dir := t.TempDir()
	p := newTransport(t, control, dir)

	before := control.NumRegisterRequests()
	_, err = dial(t, p, target)
	wantFailure(t, err, health.Denied, health.CauseNotEnrolled, "not enrolled")
	if _, err := os.Stat(filepath.Join(dir, nodeDir)); err == nil || control.NumRegisterRequests() != before {
		t.Error("the node started without a key")
	}

	putKey(t, dir, testKey, 0o600)
	if text, err := dial(t, p, target); err != nil || text != "bonjour" {
		t.Fatalf("dial = %q, %v", text, err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); !os.IsNotExist(err) {
		t.Error("the key is still there")
	}
	if info, err := os.Stat(filepath.Join(dir, nodeDir, "tailscaled.state")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file: %v, %v", info, err)
	}

	// Nothing leaves the tunnel, even toward a service that would answer.
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	for _, address := range []string{"127.0.0.1:443", "localhost:443", "example.invalid:443", "192.0.2.1:443", "other." + domain + ":443", "ingest:443", "100.100.100.100:443"} {
		_, err := dial(t, p, address)
		wantFailure(t, err, health.Unreachable, health.CauseNotFound, "absent from the private network")
	}
	if _, err := dial(t, p, open.Addr().String()); err == nil {
		t.Error("another port was dialled")
	}

	// Nothing comes in, although the policy of this tailnet allows it.
	client, err := p.server.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	status, err := client.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	own := status.TailscaleIPs[0]
	inside, err := p.server.Listen("tcp", ":443") // would answer if reached
	if err != nil {
		t.Fatal(err)
	}
	reach := func(from *tsnet.Server, port string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		conn, err := from.Dial(ctx, "tcp", net.JoinHostPort(own.String(), port))
		if err == nil {
			conn.Close()
		}
		return err
	}
	other, _ := startNode(t, control, "other-probe")
	for name, from := range map[string]*tsnet.Server{"API": api, "probe": other} {
		if reach(from, "443") == nil {
			t.Errorf("%s reached the probe", name)
		}
	}
	for _, u := range status.Self.PeerAPIURL {
		if _, port, _ := net.SplitHostPort(strings.TrimPrefix(u, "http://")); reach(api, port) == nil {
			t.Error("the peer API is reachable")
		}
	}
	inside.Close()

	// The identity survives a restart, without any key. This server would ask
	// for one at every registration, unlike the real one.
	p.Close()
	control.RequireAuthKey = ""
	p = newTransport(t, control, dir)
	if text, err := dial(t, p, target); err != nil || text != "bonjour" {
		t.Fatalf("after a restart: %q, %v", text, err)
	}
	if ip, _ := p.server.TailscaleIPs(); ip != own {
		t.Errorf("address %s, was %s", ip, own)
	}

	// Revoked while stopped: the server asks for a new login.
	control.RequireAuth = true
	p.Close()
	_, err = dial(t, p, target)
	wantFailure(t, err, health.Denied, health.CauseRevoked, "revoked")
	if p.server != nil {
		t.Error("a revoked node keeps running")
	}
	control.RequireAuth = false
	putKey(t, dir, testKey, 0o600)
	if text, err := dial(t, p, target); err != nil || text != "bonjour" {
		t.Fatalf("with a new key: %q, %v", text, err)
	}

	// Expired while running.
	if client, err = p.server.LocalClient(); err != nil {
		t.Fatal(err)
	}
	if status, err = client.Status(t.Context()); err != nil {
		t.Fatal(err)
	}
	node := control.Node(status.Self.PublicKey)
	node.KeyExpiry = time.Now().Add(-time.Hour)
	control.UpdateNode(node)
	time.Sleep(time.Second)
	_, err = dial(t, p, target)
	wantFailure(t, err, health.Denied, health.CauseRevoked, "revoked")
}

func TestRefusedEnrolment(t *testing.T) {
	control := startControl(t)
	enrol := func(text string, mode os.FileMode) (*Transport, error) {
		t.Helper()
		dir := t.TempDir()
		putKey(t, dir, text, mode)
		p := newTransport(t, control, dir)
		_, err := dial(t, p, "ingest."+domain+":443")
		if _, statErr := os.Stat(filepath.Join(dir, KeyFile)); statErr != nil {
			t.Error("the key was removed without success")
		}
		return p, err
	}
	for _, text := range []string{"tskey-client-secret-value", "tskey-api-secret-value", "secret-value", "tskey-auth-x?ephemeral=false"} {
		_, err := enrol(text, 0o600)
		wantFailure(t, err, health.Denied, health.CauseFile, "unusable")
		if e, ok := errors.AsType[*syncer.TransportError](err); ok && e.Detail != nil && strings.Contains(e.Detail.Error(), "secret-value") {
			t.Error("the error quotes the key")
		}
	}
	_, err := enrol(testKey, 0o644)
	wantFailure(t, err, health.Denied, health.CauseFile, "unusable")
	if n := control.NumRegisterRequests(); n != 0 {
		t.Errorf("%d registrations with an unusable key", n)
	}
	p, err := enrol("tskey-auth-already-used", 0o600)
	wantFailure(t, err, health.Denied, health.CauseCredentials, "refused")
	if p.server != nil {
		t.Error("the node keeps running with a refused key")
	}

	// A key that does not give the tag would act as a person.
	control.TagOwners = nil
	_, err = enrol(testKey, 0o600)
	wantFailure(t, err, health.Denied, health.CauseCredentials, "tag")
}

// TestEnrol shows the device in the console without waiting for a request,
// and tells quickly that a person must approve it.
func TestEnrol(t *testing.T) {
	control := startControl(t)
	control.RequireMachineAuth = true
	dir := t.TempDir()
	p := newTransport(t, control, dir)
	if KeyWaiting(dir) {
		t.Error("key waiting in an empty directory")
	}
	putKey(t, dir, testKey, 0o600)
	if !KeyWaiting(dir) {
		t.Error("key not seen")
	}
	start := time.Now()
	wantFailure(t, p.Enroll(t.Context()), health.Denied, health.CauseApproval, "approval in the Tailscale console")
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("told after %s", d)
	}
	nodes := control.AllNodes()
	if len(nodes) != 1 || !KeyWaiting(dir) {
		t.Fatalf("%d devices registered, key waiting: %v", len(nodes), KeyWaiting(dir))
	}
	node := nodes[0].Clone()
	node.MachineAuthorized = true
	control.UpdateNode(node)
	var err error
	for range 20 {
		if err = p.Enroll(t.Context()); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil || !Enrolled(dir) || KeyWaiting(dir) {
		t.Errorf("after the approval: %v, enrolled: %v, key waiting: %v", err, Enrolled(dir), KeyWaiting(dir))
	}
}
