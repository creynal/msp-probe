// Package directory reads the computers of an Active Directory domain. It
// only binds and searches: nothing is ever written.
package directory

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/secret"
)

const (
	pageSize     = 500
	maxComputers = 5000

	connectWithin = 10 * time.Second
	answerWithin  = 30 * time.Second
	readWithin    = 5 * time.Minute

	maxMessage = 1 << 20 // one computer, or the end of a page
	maxRead    = 32 << 20
)

func init() { ber.MaxPacketLengthBytes = maxMessage }

// Only enabled computers. The numbers are the bitwise AND rule of Active
// Directory and the flag of a disabled account.
const filter = "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"

// Flags of userAccountControl.
const (
	serverTrust    = 0x2000    // domain controller
	partialSecrets = 0x4000000 // read-only domain controller
)

// Access tells where the directory is and where the secrets are.
type Access struct {
	Server       string // name verified in the certificate
	Address      netip.AddrPort
	CAFile       string // empty: authorities of the system
	BaseDN       string
	User         string
	PasswordFile string
}

// Computer is one account of the domain.
type Computer struct {
	GUID       string
	Name       string // full DNS name
	OS         string
	OSVersion  string
	Controller bool
}

// failure tells how bad an error is, for the health of the collector.
type failure struct {
	state health.State
	code  string
	text  string
}

func (f failure) Error() string { return f.text }
func (f failure) Code() string  { return f.code }

func unreachable(code, format string, args ...any) error {
	return failure{health.Unreachable, code, fmt.Sprintf(format, args...)}
}

type credentials struct {
	password string
	roots    *x509.CertPool
	digest   [sha256.Size]byte // tells whether the files changed
}

func (a Access) load() (c credentials, err error) {
	text, err := secret.ReadFile(a.PasswordFile, true)
	if err != nil {
		return c, failure{health.Denied, health.CauseFile, err.Error()}
	}
	// A space may belong to the password, unlike the end of the line.
	c.password = strings.TrimRight(string(text), "\r\n")
	if c.password == "" || strings.ContainsAny(c.password, "\r\n\x00") {
		return c, failure{health.Denied, health.CauseFile, a.PasswordFile + ": expected a password on a single line"}
	}
	hash := sha256.New()
	fmt.Fprintf(hash, "%d:%s", len(text), text)
	if a.CAFile != "" {
		text, err := secret.ReadFile(a.CAFile, false)
		if err != nil {
			return c, unreachable(health.CauseFile, "%v", err)
		}
		c.roots = x509.NewCertPool()
		if !c.roots.AppendCertsFromPEM(text) {
			return c, unreachable(health.CauseFile, "%s: no readable CA certificate", a.CAFile)
		}
		hash.Write(text)
	}
	hash.Sum(c.digest[:0])
	return c, nil
}

// limited bounds what the server may send.
type limited struct {
	net.Conn
	left int
}

func (l *limited) Read(b []byte) (int, error) {
	if l.left <= 0 {
		return 0, errors.New("response too large")
	}
	n, err := l.Conn.Read(b[:min(len(b), l.left)])
	l.left -= n
	return n, err
}

// read lists the computers. Those obtained before an error are returned
// with it: each one is valid by itself.
func (a Access) read(ctx context.Context, c credentials) ([]Computer, error) {
	ctx, cancel := context.WithTimeout(ctx, readWithin)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: connectWithin}).DialContext(ctx, "tcp", a.Address.String())
	if err != nil {
		return nil, unreachable(health.NetworkCode(err), "cannot connect: %v", err)
	}
	defer raw.Close()
	defer context.AfterFunc(ctx, func() { raw.Close() })()

	secure := tls.Client(&limited{raw, maxRead}, &tls.Config{ServerName: a.Server, RootCAs: c.roots, MinVersion: tls.VersionTLS12})
	handshake, done := context.WithTimeout(ctx, connectWithin)
	defer done()
	if err := secure.HandshakeContext(handshake); err != nil {
		if _, refused := errors.AsType[*tls.CertificateVerificationError](err); refused {
			return nil, unreachable(health.CauseCertificate, "certificate refused: %v", err)
		}
		code := health.NetworkCode(err)
		if code == health.CauseProtocol {
			code = health.CauseTLS
		}
		return nil, unreachable(code, "TLS failed: %v", err)
	}
	conn := ldap.NewConn(secure, true)
	conn.SetTimeout(answerWithin)
	conn.Start()
	defer conn.Close()
	if err := conn.Bind(a.User, c.password); err != nil {
		return nil, describe(err)
	}

	paging := ldap.NewControlPaging(pageSize)
	var list []Computer
	for range 2 * maxComputers / pageSize {
		// Referrals are ignored: they lead to other servers.
		result, err := conn.Search(ldap.NewSearchRequest(a.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(answerWithin/time.Second), false,
			filter, []string{"objectGUID", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl"}, []ldap.Control{paging}))
		if result != nil {
			for _, e := range result.Entries {
				if computer, ok := parse(e); ok {
					list = append(list, computer)
				}
			}
		}
		if err != nil {
			return list[:min(len(list), maxComputers)], describe(err)
		}
		next, _ := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		more := next != nil && len(next.Cookie) > 0
		if len(list) > maxComputers || more && len(list) == maxComputers {
			return list[:maxComputers], failure{health.Partial, health.CauseLimit, fmt.Sprintf("more than %d computers, narrow base_dn", maxComputers)}
		}
		if !more {
			if len(list) == 0 {
				return nil, failure{health.Partial, health.CauseEmpty, "no readable computer under base_dn"}
			}
			return list, nil
		}
		paging.SetCookie(next.Cookie)
	}
	return list, failure{health.Partial, health.CauseProtocol, "endless paging"}
}

// parse leaves out the accounts prepared for a computer that never joined.
func parse(e *ldap.Entry) (Computer, bool) {
	guid := e.GetRawAttributeValue("objectGUID")
	c := Computer{Name: strings.TrimSuffix(e.GetAttributeValue("dNSHostName"), "."), OS: e.GetAttributeValue("operatingSystem"), OSVersion: e.GetAttributeValue("operatingSystemVersion")}
	if len(guid) != 16 || !hostName.MatchString(c.Name) || len(c.Name) > 253 {
		return c, false
	}
	// The first three groups are little-endian.
	c.GUID = hex.EncodeToString([]byte{guid[3], guid[2], guid[1], guid[0]}) + "-" + hex.EncodeToString([]byte{guid[5], guid[4]}) + "-" +
		hex.EncodeToString([]byte{guid[7], guid[6]}) + "-" + hex.EncodeToString(guid[8:10]) + "-" + hex.EncodeToString(guid[10:])
	flags, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	c.Controller = flags&(serverTrust|partialSecrets) != 0
	return c, true
}

// describe does not quote the server, whose message may be long and holds
// internal details.
func describe(err error) error {
	e, ok := errors.AsType[*ldap.Error](err)
	if !ok {
		return unreachable(health.NetworkCode(err), "exchange interrupted: %v", err)
	}
	switch e.ResultCode {
	case ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultStrongAuthRequired:
		return failure{health.Denied, health.CauseCredentials, "account or password refused"}
	case ldap.LDAPResultInsufficientAccessRights:
		return failure{health.Denied, health.CausePermission, "read access refused"}
	case ldap.LDAPResultNoSuchObject, ldap.LDAPResultReferral:
		return failure{health.Partial, health.CauseNotFound, "base_dn not found on this controller"}
	case ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultTimeLimitExceeded, ldap.LDAPResultAdminLimitExceeded:
		return failure{health.Partial, health.CauseLimit, "server limit reached"}
	}
	if e.ResultCode < ldap.ErrorNetwork {
		return unreachable(health.CauseProtocol, "LDAP error %d", e.ResultCode)
	}
	return unreachable(health.NetworkCode(e.Err), "exchange interrupted: %v", e.Err)
}
