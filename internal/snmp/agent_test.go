package snmp

import (
	"cmp"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// agent is a simulated device. It records the kinds of requests: a probe
// that only reads never sends anything but GET and GETBULK.
type agent struct {
	t      *testing.T
	conn   *net.UDPConn
	server *gosnmp.GoSNMP // the account that it accepts
	engine string

	mu       sync.Mutex
	objects  map[string]gosnmp.SnmpPDU
	kinds    map[gosnmp.PDUType]int
	tamper   func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket // nil answer: silence
	raw      []byte                                        // sent instead of any answer
	maxBinds int
	order    []string // of the objects, until they change
}

const (
	reportEngine  = ".1.3.6.1.6.3.15.1.1.4.0"
	reportDigest  = ".1.3.6.1.6.3.15.1.1.5.0"
	reportUser    = ".1.3.6.1.6.3.15.1.1.3.0"
	testCommunity = "synthetic-community"
)

func account(user, auth, priv string) *gosnmp.UsmSecurityParameters {
	return &gosnmp.UsmSecurityParameters{UserName: user, AuthenticationProtocol: gosnmp.SHA256, AuthenticationPassphrase: auth,
		PrivacyProtocol: gosnmp.AES, PrivacyPassphrase: priv}
}

func newAgent(t *testing.T) *agent {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{t: t, conn: conn, engine: "\x80\x00\x1f\x88\x04synthetic", objects: make(map[string]gosnmp.SnmpPDU), kinds: make(map[gosnmp.PDUType]int)}
	sp := account("sonde", "synthetic-auth", "synthetic-priv")
	sp.AuthoritativeEngineID, sp.AuthoritativeEngineBoots, sp.AuthoritativeEngineTime = a.engine, 3, 1000
	a.server = &gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv,
		SecurityParameters: sp, MaxOids: 1000}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 65536)
		for {
			n, from, err := conn.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			if answer := a.answer(slices.Clone(buffer[:n])); answer != nil {
				conn.WriteToUDP(answer, from)
			}
		}
	}()
	t.Cleanup(func() { conn.Close(); <-done })
	return a
}

func (a *agent) set(oid string, kind gosnmp.Asn1BER, value any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.order = nil
	a.objects[oid] = gosnmp.SnmpPDU{Name: oid, Type: kind, Value: value}
}

func (a *agent) alter(f func(p *gosnmp.SnmpPacket) *gosnmp.SnmpPacket) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tamper = f
}

func (a *agent) garble(raw []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.raw = raw
}

func (a *agent) shorten(binds int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.maxBinds = binds
}

func (a *agent) remove(prefix string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.order = nil
	for oid := range a.objects {
		if strings.HasPrefix(oid, prefix) {
			delete(a.objects, oid)
		}
	}
}

// target reaches the agent with the right secrets.
func (a *agent) target(version string) Target {
	dir := a.t.TempDir()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text+"\n"), 0o600); err != nil {
			a.t.Fatal(err)
		}
		return path
	}
	t := Target{Name: "switch-1", Address: a.conn.LocalAddr().(*net.UDPAddr).AddrPort(), Version: version}
	t.Address = netip.AddrPortFrom(t.Address.Addr().Unmap(), t.Address.Port())
	if version == Version2c {
		t.CommunityFile = file("community", testCommunity)
		return t
	}
	t.User, t.AuthProtocol, t.PrivProtocol = "sonde", "sha256", "aes"
	t.AuthFile, t.PrivFile = file("auth", "synthetic-auth"), file("priv", "synthetic-priv")
	return t
}

func (a *agent) answer(raw []byte) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.raw != nil {
		return a.raw
	}
	open := &gosnmp.GoSNMP{Version: gosnmp.Version2c, MaxOids: 1000}
	request, err := decodeSafely(open, raw)
	if err == nil && request.Version == gosnmp.Version2c {
		if request.Community != testCommunity {
			return nil
		}
		return a.marshal(a.respond(request))
	}
	return a.secure(raw)
}

func (a *agent) secure(raw []byte) []byte {
	open := &gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.NoAuthNoPriv, MaxOids: 1000,
		SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: "-"}}
	header, _ := decodeSafely(open, raw)
	usm := header.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	report := func(oid string) []byte {
		return a.marshal(&gosnmp.SnmpPacket{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.NoAuthNoPriv,
			MsgID: header.MsgID, RequestID: header.RequestID, PDUType: gosnmp.Report, ContextEngineID: a.engine,
			SecurityParameters: &gosnmp.UsmSecurityParameters{AuthoritativeEngineID: a.engine, AuthoritativeEngineBoots: 3, AuthoritativeEngineTime: 1000, UserName: usm.UserName},
			Variables:          []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Counter32, Value: uint32(1)}}})
	}
	switch {
	case usm.AuthoritativeEngineID == "":
		return report(reportEngine)
	case usm.UserName != "sonde":
		return report(reportUser)
	}
	request, err := a.server.UnmarshalTrap(raw, false)
	if err != nil {
		if strings.Contains(err.Error(), "authentic") {
			return report(reportDigest)
		}
		return nil // like the agents that cannot decrypt
	}
	response := a.respond(request)
	if response == nil {
		return nil
	}
	sp := a.server.SecurityParameters.Copy().(*gosnmp.UsmSecurityParameters)
	response.SecurityParameters, response.MsgFlags, response.ContextEngineID = sp, gosnmp.AuthPriv, a.engine
	if err := sp.InitPacket(response); err != nil {
		a.t.Error(err)
	}
	return a.marshal(response)
}

func (a *agent) marshal(p *gosnmp.SnmpPacket) []byte {
	if p == nil {
		return nil
	}
	data, err := p.MarshalMsg()
	if err != nil {
		a.t.Error(err)
	}
	return data
}

func compareOIDs(x, y string) int {
	return slices.CompareFunc(strings.Split(x[1:], "."), strings.Split(y[1:], "."), func(a, b string) int {
		i, _ := strconv.Atoi(a)
		j, _ := strconv.Atoi(b)
		return cmp.Compare(i, j)
	})
}

func (a *agent) respond(request *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
	a.kinds[request.PDUType]++
	response := &gosnmp.SnmpPacket{Version: request.Version, Community: request.Community, SecurityModel: request.SecurityModel,
		MsgID: request.MsgID, RequestID: request.RequestID, PDUType: gosnmp.GetResponse}
	switch request.PDUType {
	case gosnmp.GetRequest:
		for _, v := range request.Variables {
			found, ok := a.objects[v.Name]
			if !ok {
				found = gosnmp.SnmpPDU{Name: v.Name, Type: gosnmp.NoSuchObject}
			}
			response.Variables = append(response.Variables, found)
		}
	case gosnmp.GetBulkRequest:
		if a.order == nil {
			a.order = slices.SortedFunc(maps.Keys(a.objects), compareOIDs)
		}
		all := a.order
		next := make([]string, len(request.Variables))
		for i, v := range request.Variables {
			next[i] = v.Name
		}
		for range request.MaxRepetitions {
			for i := range next {
				at, exact := slices.BinarySearchFunc(all, next[i], compareOIDs)
				if exact {
					at++
				}
				v := gosnmp.SnmpPDU{Name: next[i], Type: gosnmp.EndOfMibView}
				if at < len(all) {
					v, next[i] = a.objects[all[at]], all[at]
				}
				if a.maxBinds == 0 || len(response.Variables) < a.maxBinds {
					response.Variables = append(response.Variables, v)
				}
			}
		}
	}
	if a.tamper != nil {
		return a.tamper(response)
	}
	return response
}

// fill makes the agent a switch with that many ports, plus a loopback.
func (a *agent) fill(ports int) {
	a.set(oidDescription, gosnmp.OctetString, "Synthetic Switch\r\nVersion 1.2")
	a.set(oidObject, gosnmp.ObjectIdentifier, ".1.3.6.1.4.1.9.1.1208")
	a.set(oidUptime, gosnmp.TimeTicks, uint32(360000))
	a.set(oidName, gosnmp.OctetString, "sw-floor-1")
	a.set(oidServices, gosnmp.Integer, 2)
	a.set(".1.3.6.1.2.1.1.4.0", gosnmp.OctetString, "contact personnel")
	a.set(oidBridge, gosnmp.OctetString, "\x00\x1b\x54\x00\x00\x00")
	for i := 1; i <= ports+1; i++ {
		a.port(i, 1)
	}
	at := func(column int, index string) string { return oidEntity + strconv.Itoa(column) + "." + index }
	a.set(at(5, "1"), gosnmp.Integer, 11) // stack
	a.set(at(5, "1001"), gosnmp.Integer, 3)
	a.set(at(5, "2001"), gosnmp.Integer, 3)
	a.set(at(11, "1001"), gosnmp.OctetString, "SYNTH0001")
	a.set(at(12, "1001"), gosnmp.OctetString, "Synthetic")
	a.set(at(13, "1001"), gosnmp.OctetString, "SW-48T")
	a.set(at(13, "2001"), gosnmp.OctetString, "other member")
}

// port fills a row whose counters are all multiples of factor.
func (a *agent) port(i int, factor uint64) {
	at := func(column int) string { return oidInterfaces + strconv.Itoa(column) + "." + strconv.Itoa(i) }
	kind, status := 6, 1
	if i == 1 {
		kind = kindLoopback
	}
	if i == 3 {
		status = 2
	}
	a.set(at(2), gosnmp.OctetString, "Port "+strconv.Itoa(i))
	a.set(at(3), gosnmp.Integer, kind)
	a.set(at(5), gosnmp.Gauge32, uint32(1e9))
	a.set(at(6), gosnmp.OctetString, "\x00\x1b\x54\x00"+string([]byte{byte(i >> 8), byte(i)}))
	a.set(at(8), gosnmp.Integer, status)
	for n, column := range []int{10, 13, 14, 16, 19, 20} {
		a.set(at(column), gosnmp.Counter32, uint32(factor*uint64(n+1)))
	}
	x := func(column int) string { return oidExtended + strconv.Itoa(column) + "." + strconv.Itoa(i) }
	a.set(x(1), gosnmp.OctetString, "Gi0/"+strconv.Itoa(i))
	a.set(x(6), gosnmp.Counter64, 1e12*factor)
	a.set(x(10), gosnmp.Counter64, 2e12*factor)
	a.set(x(15), gosnmp.Gauge32, uint32(10000))
	a.set(x(19), gosnmp.TimeTicks, uint32(0))
}
