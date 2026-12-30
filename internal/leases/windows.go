// Package leases imports what a DHCP server knows of its clients, from a
// file that the administrator exports. It asks nothing over the network.
package leases

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/creynal/msp-probe/internal/health"
)

const (
	maxFileSize = 8 << 20
	maxLeases   = 5000
	maxAhead    = 5 * time.Minute // between the clock of the server and ours

	timeFormat = "2006-01-02T15:04:05Z"
)

// columns is the contract with deploy/export-dhcp-windows.ps1. The names are
// those of the DhcpServerv4Lease class, but for the last one: at the end of
// each line, it also reveals a line cut short.
var columns = []string{"IPAddress", "ClientId", "HostName", "AddressState", "LeaseExpiryTime", "ExportedAt"}

// failure is an unusable or incomplete file. It never quotes its content.
type failure struct {
	state health.State
	code  string
	text  string
}

func (f failure) Error() string { return f.text }
func (f failure) Code() string  { return f.code }

type lease struct {
	ip   netip.Addr
	mac  string
	name string
}

type export struct {
	at      time.Time
	leases  []lease
	expired int
	outside int // of the networks of the site
	noMAC   int // clients known by another identifier
	invalid int
	first   int // line of the first invalid one
	cut     bool
}

// Check reports why the file could not be read, if it could not.
func Check(path string) error {
	f, err := open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

func open(path string) (*os.File, error) {
	info, err := os.Stat(path) // before opening: a FIFO would block
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return nil, errors.New("expected a regular file of at most 8 MiB")
	}
	// Any local account could otherwise invent devices.
	if info.Mode().Perm()&0o002 != 0 {
		return nil, ErrExposed
	}
	return os.Open(path)
}

func readFile(path string) ([]byte, error) {
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err == nil && len(data) > maxFileSize {
		err = errors.New("file larger than 8 MiB")
	}
	return data, err
}

// ErrExposed means that any account could change the file.
var ErrExposed = errors.New("file writable by every account")

var macClient = regexp.MustCompile(`^[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}$`)

// parse reads an export. Only an error about the whole file is returned: an
// invalid line does not discard the others.
func parse(data []byte, now time.Time, scopes []netip.Prefix) (*export, error) {
	invalid := func(format string, args ...any) (*export, error) {
		return nil, failure{health.Partial, health.CauseFile, "file refused: " + fmt.Sprintf(format, args...)}
	}
	if bytes.HasPrefix(data, []byte{0xff, 0xfe}) || bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		return invalid("UTF-16 encoding, expected UTF-8")
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\ufeff"))))
	r.FieldsPerRecord = len(columns)
	r.ReuseRecord = true
	if header, err := r.Read(); err != nil || !slices.Equal(header, columns) {
		return invalid("unexpected first line, expected columns %s", strings.Join(columns, ","))
	}
	e := &export{}
	reject := func(line int) {
		if e.invalid++; e.first == 0 {
			e.first = line
		}
	}
	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			line := 0
			if p, ok := errors.AsType[*csv.ParseError](err); ok {
				line = p.StartLine
			}
			reject(line)
			continue
		}
		line, _ := r.FieldPos(0)
		at, err := time.Parse(timeFormat, record[5])
		if err != nil {
			reject(line)
			continue
		}
		if e.at.IsZero() {
			e.at = at
		} else if !at.Equal(e.at) {
			return invalid("several export dates")
		}
		if !e.add(record, now, scopes) {
			reject(line)
		}
	}
	if e.at.IsZero() {
		return invalid("no readable lease")
	}
	if e.at.After(now.Add(maxAhead)) {
		return invalid("export date in the future, check the clock")
	}
	return e, nil
}

// add keeps a lease in force, and tells whether the line was understood.
func (e *export) add(record []string, now time.Time, scopes []netip.Prefix) bool {
	switch record[3] {
	case "Active", "ActiveReservation":
	case "Offered", "Declined", "Expired", "InactiveReservation":
		return true // nobody holds the address
	default:
		return false
	}
	ip, err := netip.ParseAddr(record[0])
	if err != nil || !ip.Is4() {
		return false
	}
	// A reservation, or a lease without limit, has no expiry.
	if text := record[4]; text != "" {
		expiry, err := time.Parse(timeFormat, text)
		if err != nil {
			return false
		}
		if !expiry.After(now) {
			e.expired++
			return true
		}
	}
	if !slices.ContainsFunc(scopes, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		e.outside++
		return true
	}
	if record[1] == "" {
		return false
	}
	mac := strings.ReplaceAll(strings.ToLower(record[1]), "-", ":")
	if !macClient.MatchString(record[1]) || !usable(mac) {
		e.noMAC++
		return true
	}
	if len(e.leases) == maxLeases {
		e.cut = true
		return true
	}
	e.leases = append(e.leases, lease{ip, mac, strings.TrimSuffix(strings.TrimSpace(record[2]), ".")})
	return true
}

// problem tells what is missing from an accepted export.
func (e *export) problem() error {
	switch {
	case e.invalid > 0:
		return failure{health.Partial, health.CauseIncomplete, fmt.Sprintf("%d lines refused, including line %d", e.invalid, e.first)}
	case e.cut:
		return failure{health.Partial, health.CauseLimit, fmt.Sprintf("more than %d leases, the others are ignored: narrow scopes", maxLeases)}
	case e.outside > 0 && len(e.leases)+e.noMAC == 0:
		return failure{health.Partial, health.CauseEmpty, "no lease in the networks of the site, check scopes"}
	}
	return nil
}
