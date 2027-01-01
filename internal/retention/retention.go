// Package retention keeps the local storage within its limits: it erases
// what expired, then gives up the least useful data, and counts it. Identity
// events that the API has not acknowledged are never erased.
package retention

import (
	"context"
	"database/sql"
	"log/slog"
	"math"
	"time"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/store"
)

const (
	keepHistory = 7 * 24 * time.Hour
	keepDevices = 30 * 24 * time.Hour
	// keepPrivate is for the devices known only by private MAC addresses,
	// which often change. Longer than most absences: a phone that comes back
	// later is announced as new.
	keepPrivate = 14 * 24 * time.Hour
	// keepDetails is the age after which pending measures lose precision, and
	// local copies are erased, when space is short.
	keepDetails = 24 * time.Hour
	// keepStops is the number of pending clean stops never given up.
	keepStops = 100

	// Shares of the database limit, in percent.
	highShare     = 75
	criticalShare = 90
	targetShare   = 65

	// auxiliary is kept for the journal, which reaches 5 MB, and the state of
	// the private network.
	auxiliary = 16e6
	// diskReserve is never used, for the rest of the system.
	diskReserve = 64 << 20

	purgeEvery = time.Hour
	retryEvery = 5 * time.Minute // when nothing more can be erased
	workFor    = 2 * time.Second // then the collection has its turn
	pageSize   = 4096            // SQLite's default, never changed
	chunk      = 500             // rows per transaction: a short lock and a small journal
	readChunk  = 2000            // to combine whole hours even with many links
)

// Keeper wraps every write to the database.
type Keeper struct {
	Update   func(ctx context.Context, fn func(*sql.Tx) error) error
	MaxBytes int64                 // for the whole state directory
	Free     func() (int64, error) // on the disk
	Now      func() time.Time
	Log      *slog.Logger

	next  time.Time // of the next purge
	steps []step    // left in the current one
	level health.Level
}

// Save runs fn in one transaction, telling it how full the storage is, then
// erases what must be, even if the save failed for lack of space. A failed
// purge does not fail the save.
func (k *Keeper) Save(ctx context.Context, fn func(*sql.Tx, health.Storage) error) error {
	var s health.Storage
	full := false
	save := func() error {
		return k.Update(ctx, func(tx *sql.Tx) (err error) {
			if s, err = k.assess(ctx, tx); err != nil {
				return err
			}
			if full && s.Level != health.LevelCritical {
				s.DiskFull = s.UsedBytes < s.LimitBytes/2 // far from the quota
				s.Level = health.LevelCritical
			}
			return fn(tx, s)
		})
	}
	err := save()
	if full = store.IsFull(err); full {
		err = save() // nothing was kept: at least what takes no room
	}
	if err != nil && !full {
		return err
	}
	saved := err
	if s.Level != k.level {
		if s.Level == health.LevelNormal && k.level != "" {
			k.Log.Info("storage back to normal")
		} else if s.Level != health.LevelNormal {
			k.Log.Warn("storage almost full", "level", s.Level, "disk_full", s.DiskFull, "bytes", s.UsedBytes, "limit", s.LimitBytes)
			k.next = time.Time{}
		}
		k.level = s.Level
	}
	if err := k.purge(ctx, s); err != nil && ctx.Err() == nil {
		k.Log.Error("cannot purge, retrying later", "cause", err)
		k.steps, k.next = nil, k.Now().Add(retryEvery)
	}
	return saved
}

func (k *Keeper) assess(ctx context.Context, tx *sql.Tx) (s health.Storage, err error) {
	disk, diskErr := k.Free()
	if diskErr != nil {
		disk = math.MaxInt64 / 2 // the quota alone applies
	}
	if s, err = assess(ctx, tx, k.MaxBytes, disk); err != nil {
		return s, err
	}
	// SQLite itself refuses to go beyond. Set each time: it belongs to the
	// connection, not to the file.
	return s, tx.QueryRowContext(ctx, "PRAGMA max_page_count = "+itoa(s.LimitBytes/pageSize)).Scan(new(int64))
}

// Read tells how full the storage is, without changing anything.
func Read(ctx context.Context, tx *sql.Tx, maxBytes int64, dir string) (health.Storage, error) {
	disk, err := FreeSpace(dir)
	if err != nil {
		return health.Storage{}, err
	}
	return assess(ctx, tx, maxBytes, disk)
}

func assess(ctx context.Context, tx *sql.Tx, maxBytes, disk int64) (s health.Storage, err error) {
	s = health.Storage{Level: health.LevelNormal, LimitBytes: maxBytes - auxiliary}
	used, free, err := pages(ctx, tx)
	if err != nil {
		return s, err
	}
	s.UsedBytes = used * pageSize
	switch {
	case s.UsedBytes >= s.LimitBytes/100*criticalShare:
		s.Level = health.LevelCritical
	case s.UsedBytes >= s.LimitBytes/100*highShare:
		s.Level = health.LevelHigh
	}
	// The pages already in the file remain usable on a full disk.
	if s.Level != health.LevelCritical {
		switch reusable := free * pageSize; {
		case disk+reusable < diskReserve:
			s.Level, s.DiskFull = health.LevelCritical, true
		case disk+reusable < 2*diskReserve:
			s.Level, s.DiskFull = health.LevelHigh, true
		}
	}
	s.Losses, err = health.ReadLosses(ctx, tx)
	return s, err
}

// pages returns the pages in use and the free ones in the file.
func pages(ctx context.Context, tx *sql.Tx) (used, free int64, err error) {
	var count int64
	for _, p := range []struct {
		name string
		into *int64
	}{{"page_count", &count}, {"freelist_count", &free}} {
		if err := tx.QueryRowContext(ctx, "PRAGMA "+p.name).Scan(p.into); err != nil {
			return 0, 0, err
		}
	}
	return count - free, free, nil
}

// purge continues the current one or starts a new one when due.
func (k *Keeper) purge(ctx context.Context, s health.Storage) error {
	now := k.Now()
	if k.steps == nil {
		if now.Before(k.next) && k.next.Sub(now) <= purgeEvery { // else the clock went back
			return nil
		}
		k.steps = expired()
		// Erasing pending data would not free a disk filled by others.
		if s.Level != health.LevelNormal && !s.DiskFull {
			k.steps = append(k.steps, sacrifices()...)
		}
	}
	end := time.Now().Add(workFor)
	for len(k.steps) > 0 {
		if time.Now().After(end) {
			return nil // continued after the next save
		}
		more, skip := false, false
		if err := k.Update(ctx, func(tx *sql.Tx) error {
			used, _, err := pages(ctx, tx)
			if err != nil {
				return err
			}
			if skip = k.steps[0].sacrifice && used*pageSize <= s.LimitBytes/100*targetShare; skip {
				return nil
			}
			more, err = k.steps[0].run(&work{ctx, tx, now})
			return err
		}); err != nil {
			return err
		}
		if skip || !more {
			k.steps = k.steps[1:]
		}
	}
	k.steps, k.next = nil, now.Add(purgeEvery)
	if s.Level != health.LevelNormal {
		k.next = now.Add(retryEvery)
	}
	return nil
}
