package health

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"testing"
)

func TestCodeOf(t *testing.T) {
	coded := Fault(CauseLimit, "too many")
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"none":    {nil, ""},
		"unknown": {errors.New("surprise"), CauseLocal},
		"coded":   {coded, CauseLimit},
		"wrapped": {fmt.Errorf("eth0: %w", coded), CauseLimit},
		"joined":  {errors.Join(nil, errors.New("surprise"), coded), CauseLimit},
	} {
		if got := CodeOf(tt.err); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	if coded.Error() != "too many" {
		t.Errorf("message = %q", coded)
	}
}

func TestNetworkCode(t *testing.T) {
	for want, err := range map[string]error{
		CauseTimeout: context.DeadlineExceeded, CauseRefused: os.NewSyscallError("connect", syscall.ECONNREFUSED),
		CauseReset: syscall.ECONNRESET, CauseNoRoute: syscall.ENETUNREACH, CauseUnreachable: syscall.EHOSTUNREACH, CauseProtocol: io.ErrUnexpectedEOF,
	} {
		if got := NetworkCode(fmt.Errorf("dial: %w", err)); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
	if got := NetworkCode(os.ErrDeadlineExceeded); got != CauseTimeout {
		t.Errorf("deadline of a connection: %q", got)
	}
}
