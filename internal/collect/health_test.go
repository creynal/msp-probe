package collect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creynal/msp-probe/internal/capture"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/measure"
)

func (l *lab) lastHealth() health.Snapshot {
	l.t.Helper()
	synctest.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.health) == 0 {
		l.t.Fatal("no health saved")
	}
	return l.health[len(l.health)-1]
}

func collectorOf(t *testing.T, s health.Snapshot, name string) health.Collector {
	t.Helper()
	for _, c := range s.Collectors {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no collector %s in %+v", name, s.Collectors)
	return health.Collector{}
}

func TestHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, only(newHandle()), "eth0")
		l.start()
		start := time.Now()
		time.Sleep(time.Hour)
		s := l.lastHealth()
		if silence := time.Since(s.Service.Heartbeat); silence > HeartbeatEvery+flushEvery || !s.Service.StartedAt.Equal(start) || s.Service.StoppedAt != nil {
			t.Errorf("service = %+v", s.Service)
		}
		if n := len(l.health); n > 61 {
			t.Errorf("%d writes in a silent hour", n)
		}
		// Open but silent: healthy, never heard.
		if c := collectorOf(t, s, "capture:eth0"); c.State != health.Healthy || c.LastSuccess != nil || len(s.Listened) != 0 {
			t.Errorf("capture = %+v, listened %+v", c, s.Listened)
		}
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
		if s := l.lastHealth(); s.Service.StoppedAt == nil {
			t.Error("clean stop not recorded")
		}
	})
}

func TestListenedPeriods(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		l := newLab(t, only(h), "eth0")
		l.start()
		start := time.Now()
		frame := func(at time.Duration) {
			time.Sleep(time.Until(start.Add(at)))
			h.frames <- arp(1)
		}
		frame(0)
		frame(4 * time.Minute)
		frame(8 * time.Minute)
		frame(30 * time.Minute) // e.g. the cable was unplugged
		frame(33 * time.Minute)
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
		periods := make(map[time.Duration]time.Duration)
		for _, s := range l.health {
			for _, p := range s.Listened {
				periods[p.Start.Sub(start)] = p.End.Sub(start)
			}
		}
		if len(periods) != 2 || periods[0] != 8*time.Minute || periods[30*time.Minute] != 33*time.Minute {
			t.Errorf("periods = %v", periods)
		}
		if n := len(l.health[len(l.health)-1].Listened); n != 1 {
			t.Errorf("%d periods saved again at the end, want the current one", n)
		}
	})
}

func TestCollectorStates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		opened := false
		l := newLab(t, func(string) (capture.Handle, error) {
			if opened {
				return nil, errors.New("interface down")
			}
			opened = true
			return h, nil
		}, "eth0")
		l.Tasks = append(l.Tasks, func(ctx context.Context, sink Sink) {
			sink.Report("reverse_dns", health.Unreachable, health.Fault(health.CauseTimeout, "a\nb"))
			time.Sleep(3 * flushEvery / 2)
			sink.Report("reverse_dns", health.Unreachable, health.Fault(health.CauseTimeout, "a, 2 times"))
			time.Sleep(time.Minute)
			sink.Report("reverse_dns", health.Unreachable, nil)
			<-ctx.Done()
		})
		l.start()
		time.Sleep(flushEvery)
		first := collectorOf(t, l.lastHealth(), "reverse_dns")
		if first.State != health.Unreachable || first.Cause != health.CauseTimeout || first.Message != "a ; b" || first.LastSuccess != nil {
			t.Errorf("failing: %+v", first)
		}
		// Another wording of the same failure is not a new failure.
		time.Sleep(flushEvery)
		if c := collectorOf(t, l.lastHealth(), "reverse_dns"); c.Message != "a, 2 times" || !c.Since.Equal(first.Since) {
			t.Errorf("reworded: %+v, first %+v", c, first)
		}
		failed := time.Now()
		h.fail <- errors.New("network is down")
		time.Sleep(2 * time.Minute)
		s := l.lastHealth()
		if c := collectorOf(t, s, "reverse_dns"); c.State != health.Healthy || c.LastSuccess == nil {
			t.Errorf("recovered: %+v", c)
		}
		if c := collectorOf(t, s, "capture:eth0"); c.State != health.Unreachable || c.Cause != health.CauseLocal || c.Message != "interface down" || c.Since.Sub(failed) > retryAfter {
			t.Errorf("capture: %+v", c)
		}
		l.stop()
	})
}

func TestDeniedCaptureIsRecorded(t *testing.T) {
	l := newLab(t, func(string) (capture.Handle, error) { return nil, capture.ErrPermission }, "eth0")
	if err := l.Run(t.Context()); !errors.Is(err, capture.ErrPermission) {
		t.Fatal(err)
	}
	s := l.health[0]
	if c := collectorOf(t, s, "capture:eth0"); c.State != health.Denied || c.Cause != health.CausePermission || s.Service.StoppedAt == nil {
		t.Errorf("snapshot = %+v", s)
	}
}

func TestMeasurementsAreKeptUntilSaved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, only(newHandle()), "eth0")
		next := make(chan int, 1)
		l.Tasks = append(l.Tasks, func(ctx context.Context, sink Sink) {
			planned := 0
			for {
				select {
				case n := <-next:
					for range n {
						planned++
						sink.Measure(measure.Record{Aggregate: measure.Aggregate{Planned: planned}})
					}
				case <-ctx.Done():
					planned++
					sink.Measure(measure.Record{Aggregate: measure.Aggregate{Planned: planned}}) // unfinished window
					return
				}
			}
		})
		l.start()
		want := func(first, n int) {
			t.Helper()
			synctest.Wait()
			l.mu.Lock()
			defer l.mu.Unlock()
			if len(l.links) != n {
				t.Fatalf("%d windows saved, want %d", len(l.links), n)
			}
			for i, r := range l.links {
				if r.Planned != first+i {
					t.Fatalf("window %d saved at rank %d", r.Planned, i)
				}
			}
			l.links = nil
		}
		next <- 2
		time.Sleep(flushEvery + time.Second)
		want(1, 2)

		l.setFailure(errors.New("disk full"))
		next <- 1
		time.Sleep(time.Minute)
		next <- maxLinks + 4 // five too many
		time.Sleep(time.Minute)
		want(0, 0)
		l.setFailure(nil)
		time.Sleep(flushEvery + time.Second)
		want(8, maxLinks)
		if lost := l.lastHealth().Service.Lost; lost != 5 {
			t.Errorf("%d losses, want 5", lost)
		}
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
		want(maxLinks+8, 1)
	})
}

// Readings and downloads are saved once, even after a failure.
func TestResultsAreSavedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t, only(newHandle()), "eth0")
		var mu sync.Mutex
		samples, downloads := 0, 0
		write, fail := l.Write, false
		l.Write = func(ctx context.Context, b Batch) error {
			mu.Lock()
			defer mu.Unlock()
			if fail && len(b.Samples)+len(b.Downloads) > 0 {
				return errors.New("disk full")
			}
			samples, downloads = samples+len(b.Samples), downloads+len(b.Downloads)
			return write(ctx, b)
		}
		more := make(chan int)
		l.Tasks = append(l.Tasks, func(ctx context.Context, sink Sink) {
			for {
				select {
				case n := <-more:
					for range n {
						sink.Sample(measure.Sample{})
						sink.Download(measure.Download{})
					}
				case <-ctx.Done():
					return
				}
			}
		})
		l.start()
		want := func(s, d int) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if samples != s || downloads != d {
				t.Errorf("%d readings and %d downloads saved, want %d and %d", samples, downloads, s, d)
			}
		}
		failing := func(v bool) {
			mu.Lock()
			defer mu.Unlock()
			fail = v
		}
		more <- 1
		time.Sleep(3 * time.Minute)
		want(1, 1)
		failing(true)
		more <- maxSamples + 1
		time.Sleep(3 * time.Minute)
		want(1, 1)
		failing(false)
		time.Sleep(3 * time.Minute)
		want(1+maxSamples, 1+maxDownloads)
		if err := l.stop(); err != nil {
			t.Fatal(err)
		}
		want(1+maxSamples, 1+maxDownloads)
	})
}

// What cannot be saved at the end must not take the stop with it.
func TestStopIsSavedAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHandle()
		l := newLab(t, only(h), "eth0")
		write := l.Write
		l.Write = func(ctx context.Context, b Batch) error {
			if len(b.Observations) > 0 {
				<-ctx.Done() // a slow card
				return ctx.Err()
			}
			return write(ctx, b)
		}
		l.start()
		h.frames <- arp(1)
		synctest.Wait()
		begin := time.Now()
		if err := l.stop(); err == nil {
			t.Error("lost observations not reported")
		}
		if d := time.Since(begin); d > stopWithin+stopAloneWithin {
			t.Errorf("stopped after %s", d)
		}
		if len(l.health) == 0 || l.lastHealth().Service.StoppedAt == nil || len(l.lastHealth().Collectors) != 1 {
			t.Errorf("health = %+v", l.health)
		}
	})
}
