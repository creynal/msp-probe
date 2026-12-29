// Package ingesttest is a reference receiver for tests. It applies the
// reception rules of docs/ingestion.md in memory, for one probe.
package ingesttest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"uuid"

	"github.com/creynal/msp-probe/internal/measure"
	"github.com/creynal/msp-probe/internal/outbox"
)

// Receiver is what the API knows about a probe.
type Receiver struct {
	Devices   map[uuid.UUID]outbox.DeviceState // present in the inventory
	New       map[uuid.UUID]int                // novelty notices by device
	Links     []measure.Record
	Samples   []measure.Sample
	Downloads []measure.Download
	Health    outbox.Health
	Refuse    func(outbox.Event) string // optional rejection code

	probe, stream uuid.UUID
	seen          map[uuid.UUID]bool // events already processed
	known         map[uuid.UUID]int64
	numbers       map[int64]uuid.UUID // events of the stream
	healthSeq     int64
	floor         int64 // first number of the last complete snapshot
	snapshots     map[uuid.UUID]*snapshot
}

type snapshot struct {
	pages   map[int]bool
	first   int64
	devices map[uuid.UUID]bool
}

// New returns a receiver for an authenticated probe.
func New(probe uuid.UUID) *Receiver {
	return &Receiver{probe: probe, Devices: make(map[uuid.UUID]outbox.DeviceState), New: make(map[uuid.UUID]int), seen: make(map[uuid.UUID]bool)}
}

// Errors that concern a whole request.
var (
	ErrProbe   = errors.New("probe_mismatch")
	ErrVersion = errors.New("unsupported_version")
	ErrStream  = errors.New("stream_conflict")
)

// Receive processes a batch and acknowledges its events.
func (r *Receiver) Receive(b outbox.Batch) (outbox.Response, error) {
	response := outbox.Response{SchemaVersion: outbox.SchemaVersion, Accepted: []uuid.UUID{}, Rejected: []outbox.Rejection{}}
	if b.SchemaVersion != outbox.SchemaVersion {
		return response, ErrVersion
	}
	if b.ProbeUUID != r.probe {
		return response, ErrProbe // the identity comes from the authentication
	}
	if b.Stream == r.stream {
		for _, e := range b.Events {
			if id, ok := r.numbers[e.Seq]; ok && id != e.ID {
				return response, ErrStream // refused as a whole
			}
		}
	} else { // numbers of different streams do not compare
		r.stream, r.healthSeq, r.floor = b.Stream, 0, 0
		r.known, r.snapshots = make(map[uuid.UUID]int64), make(map[uuid.UUID]*snapshot)
		r.numbers = make(map[int64]uuid.UUID)
		for id := range r.Devices {
			r.known[id] = 0
		}
	}
	for _, e := range b.Events {
		code := ""
		if !r.seen[e.ID] {
			if r.Refuse != nil {
				code = r.Refuse(e)
			}
			if code == "" {
				code = r.apply(e)
			}
		}
		if code != "" {
			response.Rejected = append(response.Rejected, outbox.Rejection{ID: e.ID, Code: code})
			continue
		}
		r.seen[e.ID], r.numbers[e.Seq] = true, e.ID
		response.Accepted = append(response.Accepted, e.ID)
	}
	return response, nil
}

func (r *Receiver) apply(e outbox.Event) string {
	switch e.Type {
	case outbox.TypeDeviceChanged:
		var d outbox.DeviceState
		if Strict(e.Data, &d) != nil {
			return outbox.RejectInvalid
		}
		r.replace(e.Seq, d)
	case outbox.TypeDeviceNew:
		var d outbox.DeviceNew
		if Strict(e.Data, &d) != nil {
			return outbox.RejectInvalid
		}
		r.New[d.Device]++
	case outbox.TypeDeviceMerged:
		var d outbox.DeviceMerged
		if Strict(e.Data, &d) != nil {
			return outbox.RejectInvalid
		}
		r.remove(e.Seq, d.Device)
	case outbox.TypeLinkWindow:
		var l measure.Record
		if Strict(e.Data, &l) != nil {
			return outbox.RejectInvalid
		}
		if l.Merged > 0 { // it replaces the windows received before it was made
			r.Links = slices.DeleteFunc(r.Links, func(o measure.Record) bool {
				return o.Link == l.Link && o.Path == l.Path && o.Protocol == l.Protocol && o.Target == l.Target &&
					!o.Start.Before(l.Start) && !o.End.After(l.End)
			})
		}
		r.Links = append(r.Links, l)
	case outbox.TypeSample:
		var v measure.Sample
		if Strict(e.Data, &v) != nil {
			return outbox.RejectInvalid
		}
		r.Samples = append(r.Samples, v)
	case outbox.TypeThroughput:
		var d measure.Download
		if Strict(e.Data, &d) != nil {
			return outbox.RejectInvalid
		}
		r.Downloads = append(r.Downloads, d)
	case outbox.TypeHealth:
		var h outbox.Health
		if Strict(e.Data, &h) != nil {
			return outbox.RejectInvalid
		}
		if e.Seq > r.healthSeq {
			r.Health, r.healthSeq = h, e.Seq
		}
	case outbox.TypeSnapshotPage:
		var p outbox.SnapshotPage
		if Strict(e.Data, &p) != nil || p.Page < 1 || p.Page > p.Pages {
			return outbox.RejectInvalid
		}
		r.page(e.Seq, p)
	default:
		return outbox.RejectUnsupported
	}
	return ""
}

// replace ignores a state older than the one known, than a removal or than
// the last complete snapshot.
func (r *Receiver) replace(seq int64, d outbox.DeviceState) {
	if seq > r.known[d.UUID] && seq >= r.floor {
		r.known[d.UUID], r.Devices[d.UUID] = seq, d
	}
}

func (r *Receiver) remove(seq int64, id uuid.UUID) {
	if seq > r.known[id] {
		r.known[id] = seq
		delete(r.Devices, id)
	}
}

// page uses the devices at once, but only a complete snapshot tells which
// ones are gone.
func (r *Receiver) page(seq int64, p outbox.SnapshotPage) {
	s := r.snapshots[p.Snapshot]
	if s == nil {
		s = &snapshot{pages: make(map[int]bool), devices: make(map[uuid.UUID]bool), first: seq - int64(p.Page-1)}
		r.snapshots[p.Snapshot] = s
	}
	s.pages[p.Page] = true
	for _, d := range p.Devices {
		s.devices[d.UUID] = true
		r.replace(seq, d)
	}
	if len(s.pages) < p.Pages {
		return
	}
	delete(r.snapshots, p.Snapshot)
	var gone []uuid.UUID
	for id := range r.Devices {
		if !s.devices[id] { // remove spares those found since
			gone = append(gone, id)
		}
	}
	slices.SortFunc(gone, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	for _, id := range gone {
		r.remove(s.first, id)
	}
	r.floor = max(r.floor, s.first)
}

// Strict refuses unknown fields and trailing data.
func Strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("données après le document")
	}
	return nil
}
