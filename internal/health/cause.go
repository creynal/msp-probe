package health

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
)

// Causes of a failure. They are part of the API contract, see
// docs/ingestion.md: a published code never changes meaning. The
// measurements add their own, see docs/measurements.md.
const (
	CausePermission  = "permission" // missing capability, or reading right of an account
	CauseCredentials = "credentials"
	CauseFile        = "file" // missing, unreadable, exposed or invalid
	CauseInterface   = "interface"
	CauseNoRoute     = "no_route"
	CauseTimeout     = "timeout"
	CauseRefused     = "refused" // nothing listens there
	CauseReset       = "reset"
	CauseUnreachable = "unreachable"
	CauseResolution  = "resolution" // the DNS server gives no valid answer
	CauseCertificate = "certificate"
	CauseTLS         = "tls"
	CauseProtocol    = "protocol"
	CauseRedirect    = "redirect"
	CauseLimit       = "limit"
	CauseNotFound    = "not_found" // the server does not know what is asked
	CauseEmpty       = "empty"
	CauseIncomplete  = "incomplete"
	CauseOutdated    = "outdated"
	CauseNotEnrolled = "not_enrolled"
	CauseApproval    = "approval"
	CauseRevoked     = "revoked"
	CauseSchedule    = "schedule" // outside the configured hours, not a failure
	CauseLocal       = "local"    // any other local problem
)

type fault struct{ code, message string }

func (f *fault) Error() string { return f.message }
func (f *fault) Code() string  { return f.code }

// Fault is an error with a code for the programs and a message for people.
func Fault(code, message string) error { return &fault{code, message} }

// CodeOf returns the code of an error, "" without error.
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	var coded interface{ Code() string }
	if errors.As(err, &coded) {
		return coded.Code()
	}
	return CauseLocal
}

// NetworkCode describes a failed exchange with a server.
func NetworkCode(err error) string {
	var timeout net.Error
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return CauseTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return CauseRefused
	case errors.Is(err, syscall.ECONNRESET):
		return CauseReset
	case errors.Is(err, syscall.ENETUNREACH):
		return CauseNoRoute
	case errors.Is(err, syscall.EHOSTUNREACH):
		return CauseUnreachable
	}
	return CauseProtocol
}
