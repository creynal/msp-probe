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
	Type         string           `json:"type"` // "unknown" without a reliable conclusion
	State        State            `json:"state"`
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

	first   time.Time
	deduced bool // by a rule, from facts of the same source
}

type holding struct {
	device      int64
	id          identifier
	first, last time.Time
}

// Read returns every device, oldest first. The order and content depend
// only on the database and on the freshness reference.
func Read(ctx context.Context, tx *sql.Tx, freshness Freshness) ([]Device, error) {
	return read(ctx, tx, freshness, "", "")
}

// ReadAround returns the given devices and those sharing an identifier with
// them, e.g. the previous user of an address. A merged device is replaced
// by the one that absorbed it.
func ReadAround(ctx context.Context, tx *sql.Tx, freshness Freshness, ids []uuid.UUID) ([]Device, error) {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.String()
	}
	list, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	const given = "SELECT coalesce(merged_into, id) FROM devices WHERE uuid IN (SELECT value FROM json_each(?1))"
	const held = "(kind, scope, value) IN (SELECT kind, scope, value FROM device_identifiers WHERE device_id IN (" + given + "))"
	var rows []int64
	if err := each(ctx, tx, given+" UNION SELECT device_id FROM device_identifiers WHERE "+held, func(r *sql.Rows) error {
		var id int64
		err := r.Scan(&id)
		rows = append(rows, id)
		return err
	}, string(list)); err != nil {
		return nil, err
	}
	selection, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	return read(ctx, tx, freshness, "IN (SELECT value FROM json_each(?1))", string(selection))
}

// read restricts the devices with an SQL condition on their row, if any.
func read(ctx context.Context, tx *sql.Tx, freshness Freshness, condition, selection string) ([]Device, error) {
	where, and, held := "", "", ""
	var args []any
	if condition != "" {
		where, and = "WHERE device_id "+condition, "AND id "+condition
		// The other holders tell whether an address was reassigned.
		held = "WHERE (kind, scope, value) IN (SELECT kind, scope, value FROM device_identifiers " + where + ")"
		args = []any{selection}
	}
	devices := []Device{}
	index := make(map[int64]int)
	err := each(ctx, tx, "SELECT id, uuid, first_seen, last_seen, documented_at FROM devices WHERE merged_into IS NULL "+and+" ORDER BY id",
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
		}, args...)
	if err != nil {
		return nil, err
	}

	// The last row of a group is its current holder, as in applier.holder.
	var group []holding
	flush := func() {
		for i, h := range group {
			if at, ok := index[h.device]; ok {
				addIdentifier(&devices[at], h, group, i == len(group)-1)
			}
		}
		group = group[:0]
	}
	err = each(ctx, tx, `SELECT device_id, kind, scope, value, first_seen, last_seen FROM device_identifiers
		`+held+` ORDER BY kind, scope, value, last_seen, first_seen, id`,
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
		}, args...)
	if err != nil {
		return nil, err
	}
	flush()

	facts := make([]map[string][]Evidence, len(devices)) // by attribute
	err = each(ctx, tx, "SELECT device_id, attribute, source, value, confidence, rule, first_observed, last_observed FROM observations "+where+" ORDER BY id",
		func(rows *sql.Rows) error {
			var device int64
			var attribute string
			var e Evidence
			var first, last int64
			if err := rows.Scan(&device, &attribute, &e.Source, &e.Value, &e.Confidence, &e.Rule, &first, &last); err != nil {
				return err
			}
			e.first, e.ObservedAt = fromMillis(first), fromMillis(last)
			i := index[device]
			if facts[i] == nil {
				facts[i] = make(map[string][]Evidence)
			}
			facts[i][attribute] = append(facts[i][attribute], e)
			return nil
		}, args...)
	if err != nil {
		return nil, err
	}
	err = each(ctx, tx, `SELECT device_id, type, instance, source, properties, first_observed, last_observed FROM device_services
		`+where+` ORDER BY device_id, type, instance, source`,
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
		}, args...)
	if err != nil {
		return nil, err
	}

	for i := range devices {
		devices[i].describe(facts[i])
		devices[i].State = freshness.state(devices[i])
	}
	return devices, nil
}

// describe consolidates reported facts and what the rules deduce from them.
func (d *Device) describe(facts map[string][]Evidence) {
	consolidate := func(attribute string, list []Evidence) {
		if attribute == AttrRole {
			slices.SortFunc(list, func(a, b Evidence) int {
				return cmp.Or(cmp.Compare(a.Value, b.Value), cmp.Compare(a.Source, b.Source), b.ObservedAt.Compare(a.ObservedAt))
			})
			d.Roles = slices.CompactFunc(list, func(a, b Evidence) bool { return a.Value == b.Value && a.Source == b.Source })
			return
		}
		d.Attributes[attribute] = choose(attribute, list)
	}
	if names := slices.DeleteFunc(facts[AttrName], func(e Evidence) bool { return randomName.MatchString(e.Value) }); len(names) > 0 {
		facts[AttrName] = names
	} else {
		delete(facts, AttrName)
	}
	for attribute, list := range facts {
		consolidate(attribute, list)
	}
	for attribute, list := range deduce(d.Attributes, d.Roles, d.Services, d.Interfaces) {
		consolidate(attribute, append(list, facts[attribute]...))
	}
	d.Type = summarizeType(d.Attributes[AttrType])
}

func each(ctx context.Context, tx *sql.Tx, query string, scan func(*sql.Rows) error, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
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

// voice separates what a source reports from what each rule deduces: one
// rule falling silent does not make another one obsolete.
func (e Evidence) voice() string {
	if e.deduced {
		return e.Source + "\x00" + e.Rule
	}
	return e.Source
}

// choose retains the most reliable value, then the most recent. Each voice
// speaks through its latest value; an older one only counts if the voice
// kept alternating between both.
func choose(attribute string, list []Evidence) Value {
	slices.SortFunc(list, func(a, b Evidence) int {
		return cmp.Or(b.ObservedAt.Compare(a.ObservedAt), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Value, b.Value), cmp.Compare(a.Rule, b.Rule))
	})
	latest := make(map[string]Evidence)
	var best Evidence
	var active []Evidence
	for _, e := range list {
		newer, superseded := latest[e.voice()]
		if !superseded {
			latest[e.voice()] = e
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
		if !agree(attribute, e.Value, best.Value) {
			v.Conflicts = append(v.Conflicts, e)
		}
	}
	return v
}

// agree also accepts an OS that only lacks details, e.g. "Windows" and
// "Windows 11 Pro".
func agree(attribute, a, b string) bool {
	a, b = comparisonKey(attribute, a), comparisonKey(attribute, b)
	return a == b || attribute == AttrOS && (strings.HasPrefix(a, b+" ") || strings.HasPrefix(b, a+" "))
}

// comparisonKey ignores case and, for names, the DNS suffix.
func comparisonKey(attribute, value string) string {
	value = strings.ToLower(value)
	if attribute == AttrName {
		value, _, _ = strings.Cut(value, ".")
	}
	return value
}
