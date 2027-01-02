// Package tailnet is the private transport to the ingestion API: an embedded
// Tailscale node that only opens connections, and only to nodes of the
// tailnet.
package tailnet

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tsnet"
	"tailscale.com/types/opt"
	"tailscale.com/wgengine/netstack"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/outbox"
	"github.com/creynal/msp-probe/internal/secret"
	"github.com/creynal/msp-probe/internal/syncer"
)

const (
	// Tag is the only identity under which the probe accepts to send.
	Tag = "tag:probe"

	// KeyFile is where the RMM leaves the single-use enrolment key, in the
	// state directory. It is removed once used.
	KeyFile = "enroll.key"

	nodeDir      = "tsnet"
	enrolledFile = "enrolled" // in nodeDir: this node was accepted once

	apiPort = "443"
	upFor   = 45 * time.Second // shorter than a request

	publicIPFor = 5 * time.Second // then the address is unknown
)

// Transport connects to the API. The node starts at the first use.
type Transport struct {
	StateDir string // private directory of the probe
	Hostname string // shown in the administration console
	Log      *slog.Logger

	controlURL string // replaced by tests

	mu     sync.Mutex
	server *tsnet.Server
}

func failure(state health.State, code, cause string, detail error) error {
	return &syncer.TransportError{State: state, Code: code, Cause: cause, Detail: detail}
}

// Dial connects to a node of the tailnet, designated by its full name. The
// name is not asked to any DNS server, and the connection only exists inside
// the tunnel: tsnet.Server.Dial would use the network of the host for an
// address that is not in the tailnet.
func (t *Transport) Dial(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if port != apiPort {
		return nil, fmt.Errorf("port %s forbidden", port)
	}
	ctx, cancel := context.WithTimeout(ctx, upFor)
	defer cancel()
	t.mu.Lock()
	defer t.mu.Unlock()
	status, err := t.up(ctx)
	if err != nil {
		return nil, err
	}
	target, ok := lookup(status, host)
	if !ok {
		return nil, failure(health.Unreachable, health.CauseNotFound, "API absent from the private network, or not allowed for this probe", nil)
	}
	source, ok := sameFamily(status.TailscaleIPs, target)
	if !ok {
		return nil, errors.New("no address compatible with that of the API")
	}
	stack, ok := t.server.Sys().Netstack.Get().(*netstack.Impl)
	if !ok {
		return nil, errors.New("internal network stack unavailable")
	}
	conn, err := stack.DialContextTCPWithBind(ctx, source, netip.AddrPortFrom(target, 443))
	if err != nil {
		return nil, err // not conn, which is a typed nil
	}
	return conn, nil
}

func lookup(status *ipnstate.Status, host string) (netip.Addr, bool) {
	for _, p := range status.Peer {
		if name := strings.TrimSuffix(p.DNSName, "."); name != "" && strings.EqualFold(name, host) && len(p.TailscaleIPs) > 0 {
			return p.TailscaleIPs[0], true
		}
	}
	return netip.Addr{}, false
}

func sameFamily(list []netip.Addr, as netip.Addr) (netip.Addr, bool) {
	i := slices.IndexFunc(list, func(a netip.Addr) bool { return a.Is4() == as.Is4() })
	if i < 0 {
		return netip.Addr{}, false
	}
	return list[i], true
}

// up returns the state of a running node, starting it if needed.
func (t *Transport) up(ctx context.Context) (*ipnstate.Status, error) {
	dir := filepath.Join(t.StateDir, nodeDir)
	keyPath := filepath.Join(t.StateDir, KeyFile)
	marker := filepath.Join(dir, enrolledFile)
	_, err := os.Stat(marker)
	enrolled := err == nil
	key, err := readKey(keyPath)
	if err != nil {
		return nil, failure(health.Denied, health.CauseFile, "unusable enrollment key", err)
	}
	if t.server == nil {
		if key == "" && !enrolled {
			return nil, failure(health.Denied, health.CauseNotEnrolled, "probe not enrolled, enrollment key expected", nil) // nothing was emitted
		}
		if err := t.start(ctx, dir, key); err != nil {
			t.stop()
			return nil, failure(health.Partial, health.CauseLocal, "cannot start the private transport", err)
		}
	}
	status, err := t.wait(ctx)
	if err != nil {
		return nil, t.explain(err, key != "", enrolled)
	}
	// A key without the tag would give the rights of a person.
	if status.Self == nil || status.Self.Tags == nil || !slices.Equal(status.Self.Tags.AsSlice(), []string{Tag}) {
		t.stop()
		return nil, failure(health.Denied, health.CauseCredentials, "Tailscale identity without the single tag "+Tag, nil)
	}
	if !enrolled {
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			return nil, failure(health.Partial, health.CauseLocal, "cannot save the enrollment", err)
		}
		t.Log.Info("probe enrolled in the private network")
	}
	if key != "" {
		if err := os.Remove(keyPath); err != nil {
			t.Log.Warn("enrollment key used but cannot be deleted", "cause", err)
		}
	}
	return status, nil
}

// wait returns when the node is connected, or as soon as a person must approve
// it: tsnet would say nothing before the deadline.
func (t *Transport) wait(ctx context.Context) (*ipnstate.Status, error) {
	client, err := t.server.LocalClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() {
		defer close(done)
		for seen := 0; seen < 2; { // not a passing state
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
			if s, err := client.StatusWithoutPeers(ctx); err == nil && s.BackendState == ipn.NeedsMachineAuth.String() {
				seen++
			} else {
				seen = 0
			}
		}
		cancel()
	}()
	return t.server.Up(ctx)
}

// Enroll registers the node with the waiting key, without any request to the
// API: the device appears at once in the console.
func (t *Transport) Enroll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, upFor)
	defer cancel()
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.up(ctx)
	return err
}

// PublicIP asks the Tailscale relays which address they see now. It returns
// nil if they do not tell, for example where UDP is blocked, and an error only
// if the private network is not available.
func (t *Transport) PublicIP(ctx context.Context) (*outbox.PublicIP, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	starting, cancel := context.WithTimeout(ctx, upFor)
	defer cancel()
	if _, err := t.up(starting); err != nil {
		return nil, err
	}
	return publicAddresses(t.netcheck(ctx)), nil
}

// netcheck returns a new report of the running node, nil if none came in time.
// An idle node no longer refreshes the last one.
func (t *Transport) netcheck(ctx context.Context) *netcheck.Report {
	conn, ok := t.server.Sys().MagicSock.GetOK()
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, publicIPFor)
	defer cancel()
	last := conn.GetLastNetcheckReport(ctx)
	conn.ReSTUN("public-ip")
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(50 * time.Millisecond):
		}
		// Another report, and not a later date: the clock may change.
		if r := conn.GetLastNetcheckReport(ctx); r != last {
			return r
		}
	}
}

func publicAddresses(r *netcheck.Report) *outbox.PublicIP {
	if r == nil {
		return nil
	}
	public := func(seen netip.AddrPort) netip.Addr {
		a := seen.Addr().Unmap()
		if !a.IsGlobalUnicast() || a.IsPrivate() || tsaddr.CGNATRange().Contains(a) {
			return netip.Addr{}
		}
		return a.WithZone("")
	}
	ip := outbox.PublicIP{V4: public(r.GlobalV4), V6: public(r.GlobalV6)}
	if ip == (outbox.PublicIP{}) {
		return nil
	}
	return &ip
}

func (t *Transport) start(ctx context.Context, dir, key string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	// The release is built without these features (see the Makefile). This
	// also covers a binary built by hand.
	envknob.SetNoLogsNoSupport()                    // no log sent to Tailscale
	envknob.Setenv("TS_DISABLE_PORTMAPPER", "true") // no request to the router of the site
	envknob.Setenv("TS_DISABLE_UPNP", "true")
	// Only the configuration decides of the identity.
	for _, name := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TS_CONTROL_URL"} {
		if err := os.Unsetenv(name); err != nil {
			return err
		}
	}
	control := t.controlURL
	if control == "" {
		control = ipn.DefaultControlURL
	}
	discard := func(string, ...any) {} // would show the login link
	t.server = &tsnet.Server{Dir: dir, Hostname: t.Hostname, AuthKey: key, ControlURL: control, AdvertiseTags: []string{Tag}, UserLogf: discard, Logf: discard}
	client, err := t.server.LocalClient() // starts
	if err != nil {
		return err
	}
	// Whatever the policy of the tailnet, nothing comes in.
	_, err = client.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:        ipn.Prefs{ShieldsUp: true, AutoUpdate: ipn.AutoUpdatePrefs{Apply: opt.NewBool(false)}},
		ShieldsUpSet: true, RouteAllSet: true, CorpDNSSet: true, RunSSHSet: true, RunWebClientSet: true,
		AdvertiseRoutesSet: true, ExitNodeIDSet: true, ExitNodeIPSet: true,
		AutoUpdateSet: ipn.AutoUpdatePrefsMask{ApplySet: true, CheckSet: true},
	})
	return err
}

// explain keeps the node running unless its identity is the problem: a new
// key is only read at start.
func (t *Transport) explain(err error, key, enrolled bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	state := ""
	if client, clientErr := t.server.LocalClient(); clientErr == nil {
		if s, statusErr := client.StatusWithoutPeers(ctx); statusErr == nil {
			state = s.BackendState
		}
	}
	err = fmt.Errorf("state %q: %w", state, err)
	switch state {
	case ipn.NeedsMachineAuth.String():
		return failure(health.Denied, health.CauseApproval, "probe waiting for approval in the Tailscale console", err)
	case ipn.NeedsLogin.String():
		t.stop()
		switch {
		case enrolled && !key:
			return failure(health.Denied, health.CauseRevoked, "Tailscale identity revoked or expired, new enrollment key expected", err)
		case errors.Is(err, context.DeadlineExceeded):
			return failure(health.Unreachable, health.CauseTimeout, "no answer to the enrollment, key refused or Tailscale unreachable", err)
		}
		return failure(health.Denied, health.CauseCredentials, "enrollment key refused", err)
	}
	return failure(health.Unreachable, health.CauseUnreachable, "private network unreachable", err)
}

// readKey returns "" if there is no key.
func readKey(path string) (string, error) {
	text, err := secret.ReadFile(path, true)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	key, err := ParseKey(string(text))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// ParseKey checks the form of an enrolment key and never quotes it. An OAuth
// secret or an API key would open much more than an enrolment.
func ParseKey(text string) (string, error) {
	key := strings.TrimSpace(text)
	if !strings.HasPrefix(key, "tskey-auth-") || strings.ContainsAny(key, " \t\r\n?") {
		return "", errors.New("expected a \"tskey-auth-…\" key")
	}
	return key, nil
}

// KeyWaiting reports whether an enrolment key was delivered and not used yet.
func KeyWaiting(stateDir string) bool {
	_, err := os.Lstat(filepath.Join(stateDir, KeyFile))
	return err == nil
}

// Enrolled reports whether the node of this state directory was accepted once.
func Enrolled(stateDir string) bool {
	_, err := os.Stat(filepath.Join(stateDir, nodeDir, enrolledFile))
	return err == nil
}

func (t *Transport) stop() {
	if t.server != nil {
		t.server.Close()
		t.server = nil
	}
}

// Close stops the node and keeps its identity.
func (t *Transport) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stop()
}
