package syncer

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/outbox"
)

// TestPublicIP asks for the address once per series, just before sending, and
// never lets an unknown address hold the data back.
func TestPublicIP(t *testing.T) {
	t.Parallel()
	simulate(t, false, func(f *fixture) {
		f.stop()
		calls := 0
		var answer *outbox.PublicIP
		var failed error
		f.syncer.PublicIP = func(context.Context) (*outbox.PublicIP, error) {
			calls++
			f.wait(3 * batchPause) // the time of sending comes after
			return answer, failed
		}
		f.start()
		f.wait(sendEvery)
		if calls != 0 {
			t.Errorf("%d calls with an empty queue", calls)
		}

		answer = &outbox.PublicIP{V4: netip.MustParseAddr("203.0.113.7")}
		f.fill(1200, 10)
		f.wait(sendEvery + 6*batchPause)
		f.want(0, 0, healthy)
		list := f.api.Requests()
		if len(list) != 3 || calls != 1 {
			t.Fatalf("%d requests, %d calls", len(list), calls)
		}
		for _, r := range list {
			if r.Batch.PublicIP == nil || *r.Batch.PublicIP != *answer {
				t.Errorf("public_ip = %v", r.Batch.PublicIP)
			}
			if d := r.At.Sub(r.Batch.SentAt); d < 0 || d >= batchPause {
				t.Errorf("sent_at is %s before the request", d)
			}
		}

		// Unknown this time: the previous address is not repeated.
		answer = nil
		f.fill(1, 10)
		f.wait(sendEvery + 6*batchPause)
		f.want(0, 0, healthy)
		if list = f.api.Requests(); len(list) != 1 || calls != 2 || list[0].Batch.PublicIP != nil {
			t.Errorf("unknown address: %d requests, %d calls", len(list), calls)
		}

		// The private network is down: same report as from the dialer.
		failed = &TransportError{State: health.Denied, Code: health.CauseRevoked, Cause: "identity revoked", Detail: errors.New("detail")}
		f.fill(1, 10)
		f.wait(sendEvery + 6*batchPause)
		f.want(1, 0, report{health.Denied, health.CauseRevoked + ": identity revoked"})
		if n := len(f.api.Requests()); n != 0 {
			t.Errorf("%d requests without a private network", n)
		}
	})
}
