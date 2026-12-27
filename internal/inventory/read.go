package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"uuid"
)

// Device is the consolidated view of one device. Presence dates are absent
// when no source has seen it on the LAN.
type Device struct {
	UUID         uuid.UUID        `json:"uuid"`
	FirstSeen    *time.Time       `json:"first_seen"`
	LastSeen     *time.Time       `json:"last_seen"`
	DocumentedAt *time.Time       `json:"documented_at"`
	Interfaces   []Interface      `json:"interfaces"`
	Addresses    []Address        `json:"addresses"`
	ExternalIDs  []ExternalID     `json:"external_ids"`
	Attributes   map[string]Value `json:"attributes"`
	Roles        []Evidence       `json:"roles"` // a device may have several
	Services     []SeenService    `json:"services"`
}

// SeenService is an announced service and its provenance.
type SeenService struct {
	Service
	Source    string    `json:"source"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Interface is a network card. A shared one was seen on several devices,
// e.g. a docking station: MAC-only sightings go to the latest of them.
type Interface struct {
	MAC       string    `json:"mac"`
	Private   bool      `json:"private"`
	Segment   string    `json:"segment,omitempty"` // private addresses only
	Shared    bool      `json:"shared"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Address is an IP address and the window in which the device used it.
type Address struct {
	IP         string    `json:"ip"`
	Segment    string    `json:"segment"`
	Reassigned bool      `json:"reassigned"` // another device used it since
	Conflict   bool      `json:"conflict"`   // another device used it in the same window
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// Value is the retained value of an attribute and those contradicting it.
type Value struct {
	Evidence
	Conflicts []Evidence `json:"conflicts,omitempty"`
}

// Evidence is a value with its provenance.
type Evidence struct {
	Value      string     `json:"value"`
	Source     string     `json:"source"`
	Confidence Confidence `json:"confidence"`
	Rule       string     `json:"rule"`
	ObservedAt time.Time  `json:"observed_at"`

	first time.Time
}

type holding struct {
	device      int64
	id          identifier
	first, last time.Time
}

// Read returns every device, oldest first. The order and content depend
// only on the database.
func Read(ctx context.Context, tx *sql.Tx) ([]Device, error) {
	devices := []Device{}
	index := make(map[int64]int)
	err := each(ctx, tx, "SELECT id, uuid, first_seen, last_seen, documented_at FROM devices WHERE merged_into IS NULL ORDER BY id",
		func(rows *sql.Rows) error {
			var id int64
			var text string
			var first, last, documented sql.Null[int64]
			if err := rows.Scan(&id, &text, &first, &last, &documented); err != nil {
				return err
			}
			u, err := uuid.Parse(text)
			index[id] = len(devices)
			devices = append(devices, Device{
				UUID: u, FirstSeen: optional(first), LastSeen: optional(last), DocumentedAt: optional(documented),
				Interfaces: []Interface{}, Addresses: []Address{}, ExternalIDs: []ExternalID{}, Attributes: map[string]Value{},
				Roles: []Evidence{}, Services: []SeenService{},
			})
			return err
		})
	if err != nil {
		return nil, err
	}

	// The last row of a group is its current holder, as in applier.holder.
	var group []holding
	flush := func() {
		for i, h := range group {
			addIdentifier(&devices[index[h.device]], h, group, i == len(group)-1)
		}
		group = group[:0]
	}
	err = each(ctx, tx, `SELECT device_id, kind, scope, value, first_seen, last_seen FROM device_identifiers
		ORDER BY kind, scope, value, last_seen, first_seen, id`,
		func(rows *sql.Rows) error {
			var h holding
			var first, last int64
			if err := rows.Scan(&h.device, &h.id.kind, &h.id.scope, &h.id.value, &first, &last); err != nil {
				return err
			}
			h.first, h.last = fromMillis(first), fromMillis(last)
			if len(group) > 0 && group[0].id != h.id {
				flush()
			}
			group = append(group, h)
			return nil
		})
	if err != nil {
		return nil, err
	}
	flush()

	type key struct {
		device    int64
		attribute string
	}
	evidence := make(map[key][]Evidence)
	err = each(ctx, tx, "SELECT device_id, attribute, source, value, confidence, rule, first_observed, last_observed FROM observations ORDER BY id",
		func(rows *sql.Rows) error {
			var k key
			var e Evidence
			var first, last int64
			if err := rows.Scan(&k.device, &k.attribute, &e.Source, &e.Value, &e.Confidence, &e.Rule, &first, &last); err != nil {
				return err
			}
			e.first, e.ObservedAt = fromMillis(first), fromMillis(last)
			evidence[k] = append(evidence[k], e)
			return nil
		})
	if err != nil {
		return nil, err
	}
	for k, list := range evidence {
		d := &devices[index[k.device]]
		if k.attribute == AttrRole {
			slices.SortFunc(list, func(a, b Evidence) int {
				return cmp.Or(cmp.Compare(a.Value, b.Value), cmp.Compare(a.Source, b.Source))
			})
			d.Roles = list
			continue
		}
		d.Attributes[k.attribute] = choose(k.attribute, list)
	}

	err = each(ctx, tx, `SELECT device_id, type, instance, source, properties, first_observed, last_observed FROM device_services
		ORDER BY device_id, type, instance, source`,
		func(rows *sql.Rows) error {
			var device, first, last int64
			var properties string
			var s SeenService
			if err := rows.Scan(&device, &s.Type, &s.Instance, &s.Source, &properties, &first, &last); err != nil {
				return err
			}
			s.FirstSeen, s.LastSeen = fromMillis(first), fromMillis(last)
			d := &devices[index[device]]
			if err := json.Unmarshal([]byte(properties), &s.Properties); err != nil {
				return err
			}
			d.Services = append(d.Services, s)
			return nil
		})
	if err != nil {
		return nil, err
	}
	return devices, nil
}

func each(ctx context.Context, tx *sql.Tx, query string, scan func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func optional(ms sql.Null[int64]) *time.Time {
	if !ms.Valid {
		return nil
	}
	t := fromMillis(ms.V)
	return &t
}

func addIdentifier(d *Device, h holding, group []holding, current bool) {
	switch h.id.kind {
	case kindMAC:
		mac, err := parseMAC(h.id.value)
		d.Interfaces = append(d.Interfaces, Interface{
			MAC: h.id.value, Private: err == nil && isPrivate(mac), Segment: h.id.scope,
			Shared: len(group) > 1, FirstSeen: h.first, LastSeen: h.last,
		})
	case kindIP:
		conflict := false
		for _, other := range group {
			conflict = conflict || other.device != h.device && !h.first.After(other.last) && !other.first.After(h.last)
		}
		d.Addresses = append(d.Addresses, Address{
			IP: h.id.value, Segment: h.id.scope, Reassigned: !current, Conflict: conflict,
			FirstSeen: h.first, LastSeen: h.last,
		})
	default:
		d.ExternalIDs = append(d.ExternalIDs, ExternalID{Kind: strings.TrimPrefix(h.id.kind, extPrefix), Value: h.id.value})
	}
}

// choose retains the most reliable value, then the most recent. Each source
// speaks through its latest value; an older one only counts if the source
// kept alternating between both.
func choose(attribute string, list []Evidence) Value {
	slices.SortFunc(list, func(a, b Evidence) int {
		return cmp.Or(b.ObservedAt.Compare(a.ObservedAt), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Value, b.Value))
	})
	latest := make(map[string]Evidence)
	var best Evidence
	var active []Evidence
	for _, e := range list {
		newer, superseded := latest[e.Source]
		if !superseded {
			latest[e.Source] = e
			if e.Confidence > best.Confidence {
				best = e
			}
		} else if e.ObservedAt.Before(newer.first) {
			continue
		}
		active = append(active, e)
	}
	v := Value{Evidence: best}
	for _, e := range active {
		if comparisonKey(attribute, e.Value) != comparisonKey(attribute, best.Value) {
			v.Conflicts = append(v.Conflicts, e)
		}
	}
	return v
}

// comparisonKey ignores case and, for names, the DNS suffix.
func comparisonKey(attribute, value string) string {
	value = strings.ToLower(value)
	if attribute == AttrName {
		value, _, _ = strings.Cut(value, ".")
	}
	return value
}
