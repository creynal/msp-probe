package snmp

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/health"
)

func fetch(t *testing.T, target Target) (*reading, failure) {
	t.Helper()
	secrets, err := target.load()
	if err != nil {
		t.Fatal(err)
	}
	r, err := target.read(t.Context(), secrets, time.Now)
	f, ok := errors.AsType[failure](err)
	if err != nil && !ok {
		t.Fatalf("unexpected error %#v", err)
	}
	return r, f
}

func (a *agent) onlyReads() {
	a.t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, kind := range slices.Collect(maps.Keys(a.kinds)) {
		if kind != gosnmp.GetRequest && kind != gosnmp.GetBulkRequest {
			a.t.Errorf("request of kind %v", kind)
		}
	}
}

func TestReading(t *testing.T) {
	for _, version := range []string{"3", Version2c} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			a := newAgent(t)
			a.fill(48)
			r, f := fetch(t, a.target(version))
			if f.text != "" || r == nil {
				t.Fatalf("failure %+v", f)
			}
			if r.name != "sw-floor-1" || r.description != "Synthetic Switch Version 1.2" || r.object != ".1.3.6.1.4.1.9.1.1208" ||
				r.uptime != 360000 || r.services != 2 || r.bridge != "00:1b:54:00:00:00" || r.chassis != (chassis{"Synthetic", "SW-48T", "SYNTH0001"}) {
				t.Errorf("identity %+v", r)
			}
			if len(r.ports) != 49 || r.truncated || len(r.missing) > 0 {
				t.Fatalf("%d ports", len(r.ports))
			}
			p := r.ports[47]
			if p.index != 48 || p.name != "Gi0/48" || p.mac != "00:1b:54:00:00:30" || p.status != "up" || p.speed != 1e10 || !p.wide ||
				*p.counters[inOctets] != 1e12 || *p.counters[outOctets] != 2e12 || *p.counters[inDiscards] != 2 || *p.counters[inErrors] != 3 ||
				*p.counters[outDiscards] != 5 || *p.counters[outErrors] != 6 {
				t.Errorf("port %+v", p)
			}
			if r.ports[2].status != "down" {
				t.Errorf("port 3 is %s", r.ports[2].status)
			}
			a.onlyReads()
		})
	}
}

func TestMissingObjects(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(3)
	a.shorten(3) // short answers must not lose anything
	a.remove(oidExtended)
	a.remove(oidEntity)
	a.remove(oidBridge)
	a.remove(oidInterfaces + "14.2")
	r, f := fetch(t, a.target("3"))
	if f.text != "" || len(r.ports) != 4 || r.chassis != (chassis{}) || r.bridge != "" {
		t.Fatalf("%+v, %+v", f, r)
	}
	p := r.ports[1]
	if p.name != "Port 2" || p.wide || *p.counters[inOctets] != 1 || p.counters[inErrors] != nil || p.speed != 1e9 {
		t.Errorf("port %+v", p)
	}

	// 64-bit counters are only used together, and when they really are.
	for name, change := range map[string]func(){
		"one direction": func() { a.set(oidExtended+"6.2", gosnmp.Counter64, uint64(5)) },
		"wrong type": func() {
			a.set(oidExtended+"6.2", gosnmp.Counter32, uint32(5))
			a.set(oidExtended+"10.2", gosnmp.Counter32, uint32(5))
		},
		"speed out of range": func() { a.set(oidInterfaces+"5.2", gosnmp.Gauge32, uint32(1<<32-1)) },
	} {
		change()
		r, f = fetch(t, a.target("3"))
		if p := r.ports[1]; f.text != "" || p.wide || *p.counters[inOctets] != 1 || *p.counters[outOctets] != 4 || name == "speed out of range" && p.speed != 0 {
			t.Errorf("%s: %+v, %+v", name, f, p)
		}
		a.remove(oidExtended)
	}

	a.remove(oidInterfaces)
	if r, f = fetch(t, a.target("3")); f.text != "" || len(r.missing) != 1 {
		t.Errorf("without interfaces: %+v, missing %v", f, r.missing)
	}
	a.remove(oidUptime)
	if r, f = fetch(t, a.target("3")); r != nil || f.state != health.Partial || !strings.Contains(f.text, "SNMP view") {
		t.Errorf("restricted view: %+v", f)
	}
}

func TestTooManyInterfaces(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(maxInterfaces + 40)
	r, f := fetch(t, a.target(Version2c))
	if f.text != "" || !r.truncated || len(r.ports) != maxInterfaces || r.chassis.model != "SW-48T" {
		t.Fatalf("%+v, %d ports", f, len(r.ports))
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if n, most := a.kinds[gosnmp.GetBulkRequest], 2*(maxInterfaces/repetitions+2)+2; n > most {
		t.Errorf("%d requests, at most %d are useful", n, most)
	}
	if p := r.ports[maxInterfaces-1]; !p.wide || p.counters[outErrors] == nil {
		t.Errorf("last port is incomplete: %+v", p)
	}
}

func TestSecrets(t *testing.T) {
	a := newAgent(t)
	for name, spoil := range map[string]func(x *Target) error{
		"too short":          func(x *Target) error { return os.WriteFile(x.AuthFile, []byte("1234567\n"), 0o600) },
		"several lines":      func(x *Target) error { return os.WriteFile(x.PrivFile, []byte("synthetic-1\nsynthetic-2\n"), 0o600) },
		"readable by others": func(x *Target) error { return os.Chmod(x.PrivFile, 0o644) },
		"missing":            func(x *Target) error { return os.Remove(x.AuthFile) },
	} {
		target := a.target("3")
		if err := spoil(&target); err != nil {
			t.Fatal(err)
		}
		_, err := target.load()
		if f, ok := errors.AsType[failure](err); !ok || f.state != health.Denied || f.final || strings.Contains(f.text, "synthetic") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFailures(t *testing.T) {
	secretIn := func(path, text string) {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name, version string
		prepare       func(a *agent, target *Target)
		state         health.State
		code, text    string
		final         bool
	}{
		{"wrong password", "3", func(_ *agent, x *Target) { secretIn(x.AuthFile, "not-the-password") }, health.Denied, health.CauseCredentials, "authentication password or protocol refused", true},
		{"unknown user", "3", func(_ *agent, x *Target) { x.User = "unknown" }, health.Denied, health.CauseCredentials, "account unknown", true},
		{"wrong encryption password", "3", func(_ *agent, x *Target) { secretIn(x.PrivFile, "not-the-password") }, health.Unreachable, health.CauseTimeout, "encryption password", false},
		{"wrong community", Version2c, func(_ *agent, x *Target) { secretIn(x.CommunityFile, "public") }, health.Unreachable, health.CauseTimeout, "community", false},
		{"nothing listens", "3", func(a *agent, _ *Target) { a.conn.Close() }, health.Unreachable, health.CauseRefused, "no SNMP service", false},
		{"garbage", "3", func(a *agent, _ *Target) { a.garble([]byte("\x30\x82\xff\xffgarbage")) }, health.Unreachable, health.CauseProtocol, "unreadable", false},
		{"garbage 2c", Version2c, func(a *agent, _ *Target) { a.garble(make([]byte, 40)) }, health.Unreachable, health.CauseProtocol, "unreadable", false},
		{"refused by the device", "3", func(a *agent, _ *Target) {
			a.alter(func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket { p.Error = gosnmp.AuthorizationError; return p })
		}, health.Denied, health.CausePermission, "read refused", true},
		{"error of the device", Version2c, func(a *agent, _ *Target) {
			a.alter(func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket { p.Error = gosnmp.GenErr; return p })
		}, health.Partial, health.CauseProtocol, "error reported", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			a := newAgent(t)
			a.fill(2)
			target := a.target(test.version)
			test.prepare(a, &target)
			r, f := fetch(t, target)
			if r != nil || f.state != test.state || f.code != test.code || !strings.Contains(f.text, test.text) || f.final != test.final {
				t.Errorf("got %+v", f)
			}
			for _, secret := range []string{"not-the", "public", "synthetic", "goroutine"} {
				if strings.Contains(f.text, secret) {
					t.Errorf("%q in %q", secret, f.text)
				}
			}
			a.onlyReads()
		})
	}
}

// A faulty or hostile device must not keep the probe busy.
func TestEndlessTable(t *testing.T) {
	t.Parallel()
	for name, next := range map[string]func(i int) int{
		"growing": func(i int) int { return i }, "looping": func(i int) int { return i%3 + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAgent(t)
			a.fill(2)
			n := 0
			a.alter(func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
				for i := range p.Variables {
					if !strings.HasPrefix(p.Variables[i].Name, ".1.3.6.1.2.1.1.") {
						n++
						p.Variables[i] = gosnmp.SnmpPDU{Name: oidInterfaces + "2." + strconv.Itoa(next(n)), Type: gosnmp.OctetString, Value: "x"}
					}
				}
				return p
			})
			started := time.Now()
			fetch(t, a.target(Version2c))
			a.mu.Lock()
			defer a.mu.Unlock()
			if total := a.kinds[gosnmp.GetBulkRequest] + a.kinds[gosnmp.GetRequest]; total > 130 || name == "looping" && total > 20 || time.Since(started) > readWithin {
				t.Errorf("%d requests in %s", total, time.Since(started))
			}
		})
	}
}

func TestInterruptedReading(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(3)
	a.alter(func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
		if len(p.Variables) > 5 {
			return nil
		}
		return p
	})
	r, f := fetch(t, a.target("3"))
	if r == nil || r.listed || f.state != health.Partial || f.final || !strings.Contains(f.text, "incomplete") {
		t.Errorf("%+v, %+v", r, f)
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	target := a.target("3")
	secrets, _ := target.load()
	started := time.Now()
	target.read(ctx, secrets, time.Now)
	if d := time.Since(started); d > time.Second {
		t.Errorf("stopped after %s", d)
	}
}

func TestTricklingDevice(t *testing.T) {
	t.Parallel()
	a := newAgent(t)
	a.fill(60)
	a.shorten(1)
	r, f := fetch(t, a.target(Version2c))
	a.mu.Lock()
	defer a.mu.Unlock()
	total := a.kinds[gosnmp.GetBulkRequest] + a.kinds[gosnmp.GetRequest]
	if r == nil || r.listed || f.state != health.Partial || f.code != health.CauseLimit || total != maxRequests {
		t.Errorf("%d requests, %+v", total, f)
	}
}
