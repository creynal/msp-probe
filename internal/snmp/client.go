// Package snmp reads the identity and the interface counters of configured
// devices. It only sends GET and GETBULK requests: nothing is ever written.
package snmp

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/secret"
)

const (
	answerWithin = 3 * time.Second
	readWithin   = time.Minute

	maxRequests   = 400
	maxRead       = 4 << 20
	maxInterfaces = 512
	repetitions   = 5 // rows by answer: about one Ethernet frame
	maxEntities   = 100
)

// Version2c sends its community in clear text.
const Version2c = "2c"

// Protocols accepted for SNMPv3, which is always authenticated and encrypted.
var (
	AuthProtocols = map[string]gosnmp.SnmpV3AuthProtocol{"sha": gosnmp.SHA, "sha256": gosnmp.SHA256, "sha512": gosnmp.SHA512}
	PrivProtocols = map[string]gosnmp.SnmpV3PrivProtocol{"aes": gosnmp.AES, "aes256": gosnmp.AES256, "aes256c": gosnmp.AES256C}
)

// Target is one device to read.
type Target struct {
	Name          string
	Address       netip.AddrPort
	Version       string // "3" or Version2c
	User          string
	AuthProtocol  string
	AuthFile      string
	PrivProtocol  string
	PrivFile      string
	CommunityFile string
	Tables        bool // also read what it knows of the other devices
	Every         time.Duration
}

// Causes of a failed reading.
const (
	causeTimeout  = "timeout"
	causeRefused  = "refused" // nothing listens there
	causeDenied   = "denied"
	causeProtocol = "protocol"
	causeLimit    = "limit"
	causeLocal    = "local"
)

// failure tells how bad an error is. The messages of the library are left
// out: they may hold a part of the exchange.
type failure struct {
	state health.State
	code  string
	text  string
	final bool // the device itself refused the account: do not insist
}

func (f failure) Error() string { return f.text }

type credentials struct {
	community, auth, priv string
	digest                [sha256.Size]byte // tells whether the files changed
}

func (t Target) load() (c credentials, err error) {
	hash := sha256.New()
	read := func(path string, least int, value *string) {
		if err != nil {
			return
		}
		text, fileErr := secret.ReadFile(path, true)
		if fileErr != nil {
			err = failure{health.Denied, causeDenied, fileErr.Error(), false}
			return
		}
		*value = strings.TrimRight(string(text), "\r\n")
		if len(*value) < least || strings.ContainsAny(*value, "\r\n\x00") {
			err = failure{health.Denied, causeDenied, fmt.Sprintf("%s : une seule ligne de %d caractères au moins attendue", path, least), false}
		}
		fmt.Fprintf(hash, "%d:%s", len(text), text)
	}
	if t.Version == Version2c {
		read(t.CommunityFile, 1, &c.community)
	} else {
		read(t.AuthFile, 8, &c.auth) // minimum of RFC 3414
		read(t.PrivFile, 8, &c.priv)
	}
	hash.Sum(c.digest[:0])
	return c, err
}

// reading is what a device said about itself.
type reading struct {
	at          time.Time
	uptime      uint32 // hundredths of a second
	description string
	object      string // sysObjectID
	name        string
	services    int
	bridge      string // address of the switch as a bridge
	chassis     chassis
	profile     string
	product     chassis // according to the profile
	printer     *measure.Printer
	ups         *measure.UPS
	ports       []port // by index
	listed      bool   // the interfaces were read to the end
	truncated   bool
	missing     []string // expected groups that are absent
}

type chassis struct{ vendor, model, serial string }

type port struct {
	index         int
	name          string
	kind          int
	mac           string
	status        string
	speed         uint64
	discontinuity uint64
	wide          bool // 64-bit octets
	counters      [6]*uint64
}

// Positions in port.counters.
const (
	inOctets = iota
	outOctets
	inErrors
	outErrors
	inDiscards
	outDiscards
)

const (
	oidDescription = ".1.3.6.1.2.1.1.1.0"
	oidObject      = ".1.3.6.1.2.1.1.2.0"
	oidUptime      = ".1.3.6.1.2.1.1.3.0"
	oidName        = ".1.3.6.1.2.1.1.5.0"
	oidServices    = ".1.3.6.1.2.1.1.7.0"
	oidBridge      = ".1.3.6.1.2.1.17.1.1.0"

	oidInterfaces = ".1.3.6.1.2.1.2.2.1."
	oidExtended   = ".1.3.6.1.2.1.31.1.1.1."
	oidEntity     = ".1.3.6.1.2.1.47.1.1.1.1."
)

// wire bounds what is exchanged and keeps the last answer: the library
// hides the reason of a refusal.
type wire struct {
	net.Conn
	requests, left int
	last           []byte
}

var errLimit = errors.New("limite atteinte")

func (w *wire) Write(b []byte) (int, error) {
	if w.requests--; w.requests < 0 || w.left <= 0 {
		return 0, errLimit
	}
	return w.Conn.Write(b)
}

func (w *wire) Read(b []byte) (int, error) {
	if w.left <= 0 {
		return 0, errLimit
	}
	n, err := w.Conn.Read(b)
	if n > 0 {
		w.left -= n
		w.last = append(w.last[:0], b[:n]...)
	}
	return n, err
}

type session struct {
	*gosnmp.GoSNMP
	wire *wire
}

func (t Target) open(ctx context.Context, c credentials) (*session, error) {
	g := &gosnmp.GoSNMP{
		Target: t.Address.Addr().String(), Port: t.Address.Port(), Transport: "udp", Context: ctx,
		Timeout: answerWithin, Retries: 1, MaxOids: gosnmp.MaxOids, Version: gosnmp.Version2c, Community: c.community,
	}
	if t.Version != Version2c {
		g.Version, g.Community = gosnmp.Version3, ""
		g.SecurityModel, g.MsgFlags = gosnmp.UserSecurityModel, gosnmp.AuthPriv
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:               t.User,
			AuthenticationProtocol: AuthProtocols[t.AuthProtocol], AuthenticationPassphrase: c.auth,
			PrivacyProtocol: PrivProtocols[t.PrivProtocol], PrivacyPassphrase: c.priv,
		}
	}
	if err := g.Connect(); err != nil {
		return nil, failure{health.Unreachable, causeLocal, "ouverture impossible depuis cette machine", false}
	}
	w := &wire{Conn: g.Conn, requests: maxRequests, left: maxRead}
	g.Conn = w
	return &session{g, w}, nil
}

// refusals are the reports by which a device rejects the account.
var refusals = map[string]string{
	".1.3.6.1.6.3.15.1.1.1.0": "niveau de sécurité authPriv refusé pour ce compte",
	".1.3.6.1.6.3.15.1.1.3.0": "compte inconnu de l'équipement",
	".1.3.6.1.6.3.15.1.1.5.0": "mot de passe ou protocole d'authentification refusé",
	".1.3.6.1.6.3.15.1.1.6.0": "mot de passe ou protocole de chiffrement refusé",
}

// refusal reads the last answer without the account. A report about the
// account cannot be authenticated, so the library drops it.
func (s *session) refusal() string {
	if s.Version != gosnmp.Version3 || len(s.wire.last) == 0 {
		return ""
	}
	open := gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.NoAuthNoPriv,
		MaxOids: gosnmp.MaxOids, SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: "-"}}
	p, err := decodeSafely(&open, s.wire.last)
	if err != nil || p.PDUType != gosnmp.Report || len(p.Variables) != 1 {
		return ""
	}
	return refusals[p.Variables[0].Name]
}

// decodeSafely guards against a crash of the library on malformed input.
func decodeSafely(g *gosnmp.GoSNMP, data []byte) (p *gosnmp.SnmpPacket, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("message illisible")
		}
	}()
	return g.SnmpDecodePacket(slices.Clone(data))
}

// check turns the outcome of a request into a failure.
func (s *session) check(p *gosnmp.SnmpPacket, err error) error {
	if err == nil {
		switch p.Error {
		case gosnmp.NoError:
			if p.PDUType != gosnmp.GetResponse {
				return failure{health.Unreachable, causeProtocol, "réponse inattendue", false}
			}
			return nil
		case gosnmp.AuthorizationError, gosnmp.NoAccess:
			return failure{health.Denied, causeDenied, "lecture refusée à ce compte par l'équipement", true}
		}
		return failure{health.Partial, causeProtocol, "erreur signalée par l'équipement : " + p.Error.String(), false}
	}
	if s.Context.Err() == nil {
		if text := s.refusal(); text != "" {
			return failure{health.Denied, causeDenied, text, true}
		}
	}
	timeout := net.Error(nil)
	switch {
	case errors.Is(err, errLimit) || s.wire.requests < 0 || s.wire.left <= 0:
		return failure{health.Partial, causeLimit, "équipement trop volumineux ou trop bavard, lecture interrompue", false}
	case errors.Is(err, syscall.ECONNREFUSED):
		return failure{health.Unreachable, causeRefused, "aucun service SNMP à cette adresse", false}
	case errors.Is(err, gosnmp.ErrMaxRetriesExceeded), errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		text := "aucune réponse : équipement éteint, filtrage ou communauté refusée"
		if s.Version == gosnmp.Version3 {
			text = "aucune réponse : équipement éteint ou filtrage"
			if len(s.wire.last) > 0 {
				text = "l'équipement répond mais ignore la requête : vérifier le mot de passe de chiffrement"
			}
		}
		return failure{health.Unreachable, causeTimeout, text, false}
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EPERM):
		return failure{health.Unreachable, causeLocal, "aucune route ou envoi refusé par cette machine", false}
	}
	return failure{health.Unreachable, causeProtocol, "réponse illisible ou non authentique", false}
}

// absent reports that the device has no such object.
func absent(v gosnmp.SnmpPDU) bool {
	return v.Type == gosnmp.NoSuchObject || v.Type == gosnmp.NoSuchInstance || v.Type == gosnmp.EndOfMibView || v.Type == gosnmp.Null
}

func number(v gosnmp.SnmpPDU) (uint64, bool) {
	switch v.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.Counter64, gosnmp.TimeTicks, gosnmp.Uinteger32:
		n := gosnmp.ToBigInt(v.Value)
		return n.Uint64(), n.IsUint64()
	}
	return 0, false
}

func octets(v gosnmp.SnmpPDU) string {
	if b, ok := v.Value.([]byte); ok && v.Type == gosnmp.OctetString {
		return string(b)
	}
	return ""
}

func macAddress(v gosnmp.SnmpPDU) string {
	if b := octets(v); len(b) == 6 {
		return net.HardwareAddr(b).String()
	}
	return ""
}

func (s *session) get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	p, err := s.Get(oids)
	if err := s.check(p, err); err != nil {
		return nil, err
	}
	found := make(map[string]gosnmp.SnmpPDU)
	for _, v := range p.Variables {
		if slices.Contains(oids, v.Name) && !absent(v) {
			found[v.Name] = v
		}
	}
	return found, nil
}

// table reads columns side by side. add returns false to stop there.
func (s *session) table(entry string, columns []int, add func(column, index int, v gosnmp.SnmpPDU) bool) error {
	type cursor struct {
		column int
		prefix string
		index  int
		next   string
	}
	var active []*cursor
	for _, c := range columns {
		prefix := entry + strconv.Itoa(c) + "."
		active = append(active, &cursor{c, prefix, -1, prefix[:len(prefix)-1]})
	}
	for len(active) > 0 {
		var oids []string
		for _, c := range active {
			oids = append(oids, c.next)
		}
		p, err := s.GetBulk(oids, 0, repetitions)
		if err := s.check(p, err); err != nil {
			return err
		}
		over := make(map[*cursor]bool)
		moved := false
		for i, v := range p.Variables {
			c := active[i%len(active)]
			if over[c] {
				continue
			}
			suffix, ok := strings.CutPrefix(v.Name, c.prefix)
			index, err := strconv.Atoi(suffix)
			if !ok || err != nil || absent(v) || index <= c.index { // a faulty agent could loop
				over[c] = true
				continue
			}
			c.index, c.next, moved = index, v.Name, true
			if !add(c.column, index, v) {
				return nil
			}
		}
		active = slices.DeleteFunc(active, func(c *cursor) bool { return over[c] })
		if !moved && len(over) == 0 {
			return nil
		}
	}
	return nil
}

// statuses are the values of ifOperStatus.
var statuses = []string{"", "up", "down", "testing", "unknown", "dormant", "not_present", "lower_layer_down"}

const kindLoopback = 24

// read asks a device everything. What was obtained before an error that is
// only partial is returned with it.
func (t Target) read(ctx context.Context, c credentials, now func() time.Time) (*reading, error) {
	ctx, cancel := context.WithTimeout(ctx, readWithin)
	defer cancel()
	s, err := t.open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.wire.Close() })() // stops at once
	system, err := s.get(oidDescription, oidObject, oidUptime, oidName, oidServices)
	if err != nil {
		return nil, err
	}
	r := &reading{at: now(), description: clean(octets(system[oidDescription])), name: clean(octets(system[oidName]))}
	uptime, ok := number(system[oidUptime])
	if !ok || uptime > 1<<32-1 {
		return nil, failure{health.Partial, causeDenied, "identité illisible : vue SNMP du compte trop restreinte", false}
	}
	r.uptime = uint32(uptime)
	r.object, _ = system[oidObject].Value.(string)
	services, _ := number(system[oidServices])
	r.services = int(min(services, 127))

	ports := make(map[int]*port)
	if err := s.interfaces(r, ports); err != nil {
		return r, partial(err)
	}
	r.listed = true
	if len(ports) == 0 {
		r.missing = append(r.missing, "interfaces")
	}
	for _, index := range sorted(ports) {
		r.ports = append(r.ports, *ports[index])
	}
	bridge, err := s.get(oidBridge)
	if err != nil {
		return r, partial(err)
	}
	r.bridge = macAddress(bridge[oidBridge])
	for _, more := range []func(*reading) error{s.chassis, s.printer, s.ups} {
		if err := more(r); err != nil {
			return r, partial(err)
		}
	}
	return r, nil
}

// partial applies once the device has answered: the rest may be missing,
// but the device is there and the account is right.
func partial(err error) error {
	f, _ := errors.AsType[failure](err)
	f.state, f.final = health.Partial, false
	f.text = "lecture incomplète : " + f.text
	return f
}

func sorted(ports map[int]*port) []int {
	var list []int
	for i := range ports {
		list = append(list, i)
	}
	slices.Sort(list)
	return list
}

func (s *session) interfaces(r *reading, ports map[int]*port) error {
	err := s.table(oidInterfaces, []int{2, 3, 5, 6, 8, 10, 13, 14, 16, 19, 20}, func(column, index int, v gosnmp.SnmpPDU) bool {
		p := ports[index]
		if p == nil {
			if len(ports) == maxInterfaces {
				r.truncated = true
				return false // rows come whole: the previous ones are read
			}
			p = &port{index: index, status: "unknown"}
			ports[index] = p
		}
		n, valid := number(v)
		count := func(position int) {
			if valid {
				p.counters[position] = &n
			}
		}
		switch column {
		case 2:
			p.name = clean(octets(v))
		case 3:
			p.kind = int(min(n, 1<<16))
		case 5:
			if n != 1<<32-1 { // the real speed is in the other table
				p.speed = n
			}
		case 6:
			p.mac = macAddress(v)
		case 8:
			if n > 0 && n < uint64(len(statuses)) {
				p.status = statuses[n]
			}
		case 10:
			count(inOctets)
		case 13:
			count(inDiscards)
		case 14:
			count(inErrors)
		case 16:
			count(outOctets)
		case 19:
			count(outDiscards)
		case 20:
			count(outErrors)
		}
		return true
	})
	if err != nil {
		return err
	}
	// The 64-bit counters replace the others only by pair.
	wide := make(map[int]*[2]*uint64)
	last := 0
	for index := range ports {
		last = max(last, index)
	}
	err = s.table(oidExtended, []int{1, 6, 10, 15, 19}, func(column, index int, v gosnmp.SnmpPDU) bool {
		p := ports[index]
		if p == nil {
			return index <= last
		}
		if wide[index] == nil {
			wide[index] = new([2]*uint64)
		}
		n, valid := number(v)
		switch column {
		case 1:
			if name := clean(octets(v)); name != "" {
				p.name = name
			}
		case 6, 10:
			if valid && v.Type == gosnmp.Counter64 {
				wide[index][column/10] = &n
			}
		case 15:
			if n > 0 && n < 1<<32 {
				p.speed = n * 1e6
			}
		case 19:
			p.discontinuity = n
		}
		return true
	})
	for index, pair := range wide {
		if pair[0] != nil && pair[1] != nil {
			p := ports[index]
			p.counters[inOctets], p.counters[outOctets], p.wide = pair[0], pair[1], true
		}
	}
	return err
}

const classChassis = 3 // of physical entities

// chassis describes the first chassis: in a stack, each switch is one.
func (s *session) chassis(r *reading) error {
	found, seen := 0, 0
	if err := s.table(oidEntity, []int{5}, func(_, index int, v gosnmp.SnmpPDU) bool {
		if n, _ := number(v); n == classChassis {
			found = index
		}
		seen++
		return found == 0 && seen < maxEntities
	}); err != nil || found == 0 {
		return err
	}
	at := func(column int) string { return oidEntity + strconv.Itoa(column) + "." + strconv.Itoa(found) }
	values, err := s.get(at(11), at(12), at(13))
	if err != nil {
		return err
	}
	r.chassis = chassis{serial: clean(octets(values[at(11)])), vendor: clean(octets(values[at(12)])), model: clean(octets(values[at(13)]))}
	return nil
}

// clean makes a text of the device fit for storage: descriptions often span
// several lines.
func clean(text string) string {
	text = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(text, " "), func(r rune) bool { return r <= ' ' || r >= 0x7f && r <= 0xa0 }), " ")
	const limit = 255
	if len(text) > limit {
		text = strings.TrimSpace(strings.ToValidUTF8(text[:limit], ""))
	}
	return text
}
