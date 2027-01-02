package syncer

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/outbox"
)

const (
	sendEvery  = 5 * time.Minute
	batchPause = time.Second // between the batches of a series

	firstSend     = 15 * time.Second // after an enrolment: the queue has its first events
	approvalRetry = 45 * time.Second // a technician is waiting in front of the console

	minBackoff     = 30 * time.Second
	maxBackoff     = time.Hour
	malformedRetry = time.Hour     // only an update of either side can help
	refusedRetry   = 6 * time.Hour // unless the credentials change
)

// Sink receives the state of the transmission. It never blocks.
type Sink interface {
	Report(collector string, state health.State, err error)
}

// Syncer sends the queue periodically. The queue is only emptied by the
// acknowledgements of the API.
type Syncer struct {
	Access Access
	Probe  uuid.UUID
	Dial   Dialer
	Update func(ctx context.Context, fn func(*sql.Tx) error) error
	Now    func() time.Time
	Log    *slog.Logger

	// Enroll joins the private network before the first request. It is only
	// set for a probe that is not enrolled yet, which does not wait for its
	// slot: a person must approve it.
	Enroll func(ctx context.Context) error

	// PublicIP asks for the current public address before each series. It
	// returns nil if the address is unknown, and an error only if the private
	// network is not available. Optional.
	PublicIP func(ctx context.Context) (*outbox.PublicIP, error)

	failures     int // in a row
	refused      *failure
	refusedWith  [sha256.Size]byte
	refusedUntil time.Time
}

// Run sends until ctx ends. An interrupted request is sent again by the next
// run, with the same identifiers.
func (s *Syncer) Run(ctx context.Context, sink Sink) {
	reported := ""
	wait, enroll := s.untilSlot(), s.Enroll
	if enroll != nil {
		wait = 0
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		var sent bool
		var err error
		if enroll == nil {
			sent, err = s.series(ctx)
		} else if err = enroll(ctx); err != nil {
			err = (&client{}).unreachable(err)
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil && enroll != nil {
			s.failures, enroll, wait = 0, nil, firstSend
			continue
		}
		if err == nil {
			s.failures = 0
			wait = s.untilSlot()
			if !sent {
				continue // nothing learnt about the API
			}
			if reported != "" {
				s.Log.Info("sync restored")
			}
			reported = ""
			sink.Report(health.Sync, health.Healthy, nil)
			continue
		}
		f, ok := errors.AsType[*failure](err)
		if !ok {
			f = &failure{state: health.Partial, code: health.CauseLocal, cause: "sending queue unavailable", detail: err}
		}
		wait = s.delay(f)
		if f.cause != reported {
			if f.state == health.Pending {
				s.Log.Info("sync waiting, the data stays in the queue", "cause", f.cause)
			} else {
				s.Log.Warn("sync failed, the data stays in the queue", "cause", f.cause, "detail", f.detail)
			}
			reported = f.cause
		}
		sink.Report(health.Sync, f.state, f)
	}
}

// untilSlot spreads the probes over the period: each one always sends at
// the same offset, derived from its identity.
func (s *Syncer) untilSlot() time.Duration {
	offset := binary.BigEndian.Uint32(s.Probe[:4]) % uint32(sendEvery/time.Millisecond)
	wait := (int64(offset) - s.Now().UnixMilli()) % sendEvery.Milliseconds()
	if wait <= 0 {
		wait += sendEvery.Milliseconds()
	}
	return time.Duration(wait) * time.Millisecond
}

func (s *Syncer) delay(f *failure) time.Duration {
	switch {
	case f.kind == refused:
		return s.untilSlot() // only the files are read again
	case f.kind == malformed:
		return spread(malformedRetry)
	case f.retryAfter > 0:
		return spread(f.retryAfter)
	case f.code == health.CauseApproval: // in the private network: nothing is asked to the API
		return spread(approvalRetry)
	}
	s.failures++
	d := maxBackoff
	if s.failures < 8 { // before the cap, and before any overflow
		d = min(d, minBackoff<<(s.failures-1))
	}
	return spread(d)
}

// spread adds up to a quarter: the probes stopped by the same outage must
// not all come back together.
func spread(d time.Duration) time.Duration { return d + rand.N(d/4) }

// series sends the waiting events, batch after batch.
func (s *Syncer) series(ctx context.Context) (sent bool, err error) {
	c, err := s.Access.load()
	if err != nil {
		return false, &failure{kind: refused, state: health.Denied, code: health.CauseFile, cause: "unusable credentials", detail: err}
	}
	if s.refused != nil {
		if c.digest == s.refusedWith && s.Now().Before(s.refusedUntil) {
			return false, s.refused
		}
		s.refused = nil
	}
	client := newClient(s.Access.Host, c, s.Dial)
	defer client.close()
	var public *outbox.PublicIP
	asked := s.PublicIP == nil
	for limit := outbox.MaxEvents; ; {
		var b outbox.Batch
		if err := s.Update(ctx, func(tx *sql.Tx) (err error) {
			b, err = outbox.Next(ctx, tx, s.Probe, s.Now(), limit)
			return err
		}); err != nil || len(b.Events) == 0 {
			return sent, err
		}
		if !asked {
			if public, err = s.PublicIP(ctx); err != nil {
				return sent, client.unreachable(err)
			}
			asked, b.SentAt = true, s.Now().UTC() // it may have taken some time
		}
		b.Customer, b.Site, b.PublicIP = s.Access.Customer, s.Access.Site, public
		response, err := client.send(ctx, b)
		if f, ok := errors.AsType[*failure](err); ok && f.kind == tooLarge && len(b.Events) > 1 {
			limit = len(b.Events) / 2
		} else if err != nil {
			return sent, s.failed(ctx, b, c, err)
		} else {
			if err := s.settle(ctx, b, response); errors.Is(err, outbox.ErrResponse) {
				return sent, badResponse(err)
			} else if err != nil {
				return sent, err
			}
			switch done := len(response.Accepted) + len(response.Rejected); {
			case done == 0:
				return sent, &failure{state: health.Partial, code: health.CauseProtocol, cause: "no event acknowledged by the API"}
			case done < len(b.Events):
				return true, nil // the API asks to wait for the others
			}
			sent = true
		}
		select {
		case <-ctx.Done():
			return sent, ctx.Err()
		case <-time.After(batchPause):
		}
	}
}

// failed draws the local consequences of a failure that ends the series.
func (s *Syncer) failed(ctx context.Context, b outbox.Batch, c credentials, err error) error {
	f, ok := errors.AsType[*failure](err)
	if !ok {
		return err
	}
	switch f.kind {
	case refused:
		s.refused, s.refusedWith, s.refusedUntil = f, c.digest, s.Now().Add(refusedRetry)
	case conflict:
		if err := s.Update(ctx, func(tx *sql.Tx) error { return outbox.Renew(ctx, tx) }); err != nil {
			return err
		}
	case tooLarge:
		// Alone and still refused: isolated, or it would block the queue.
		// Only one per series, because an API that finds everything too
		// large must not empty the queue at once.
		if err := s.settle(ctx, b, outbox.Response{SchemaVersion: outbox.SchemaVersion,
			Rejected: []outbox.Rejection{{ID: b.Events[0].ID, Code: outbox.RejectTooLarge}}}); err != nil {
			return err
		}
	}
	return f
}

func (s *Syncer) settle(ctx context.Context, b outbox.Batch, r outbox.Response) error {
	return s.Update(ctx, func(tx *sql.Tx) error { return outbox.Settle(ctx, tx, b, r) })
}
