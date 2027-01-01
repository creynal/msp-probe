package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
	"uuid"
)

// Identifier kinds; external identifiers are stored as "ext:<kind>".
const (
	kindMAC   = "mac"
	kindIP    = "ip"
	extPrefix = "ext:"
)

// EventDeviceNew is recorded once, in the transaction of the first sighting.
const EventDeviceNew = "device_new"

// Result tells which device received an observation.
type Result struct {
	Device  uuid.UUID
	Created bool
}

// identifier is unique per (kind, scope, value) and device. Several devices
// may hold the same one over time; the latest holder prevails.
type identifier struct{ kind, scope, value string }

func (o Observation) macIdentifier() (identifier, bool) {
	if o.MAC == "" {
		return identifier{}, false
	}
	id := identifier{kind: kindMAC, value: o.MAC}
	if mac, err := parseMAC(o.MAC); err == nil && isPrivate(mac) {
		id.scope = o.Segment
	}
	return id, true
}

// Apply records an observation inside the caller's transaction.
//
// Strong identifiers win over the MAC address. Two known devices are merged
// when an observation carrying a strong identifier links them and nothing
// contradicts it, or when a private MAC address visibly replaced another one,
// see rotated. An IP address or a name alone never selects a device.
func Apply(ctx context.Context, tx *sql.Tx, raw Observation) (Result, error) {
	o, err := raw.normalize()
	if err != nil {
		return Result{}, err
	}
	a := applier{ctx: ctx, tx: tx, o: o}
	device, created, err := a.resolve()
	if err != nil {
		return Result{}, err
	}
	if err := a.record(device); err != nil {
		return Result{}, err
	}
	if device, err = a.rotated(device); err != nil {
		return Result{}, err
	}
	var text string
	if err := tx.QueryRowContext(ctx, "SELECT uuid FROM devices WHERE id = ?", device).Scan(&text); err != nil {
		return Result{}, err
	}
	id, err := uuid.Parse(text)
	return Result{Device: id, Created: created}, err
}

// Known reports whether a device already holds the MAC address or a strong
// identifier of an observation.
func Known(ctx context.Context, tx *sql.Tx, raw Observation) (bool, error) {
	o, err := raw.normalize()
	if err != nil {
		return false, err
	}
	a := applier{ctx: ctx, tx: tx, o: o}
	var ids []identifier
	if id, ok := o.macIdentifier(); ok {
		ids = append(ids, id)
	}
	for _, ext := range o.ExternalIDs {
		ids = append(ids, identifier{kind: extPrefix + ext.Kind, value: ext.Value})
	}
	for _, id := range ids {
		if device, err := a.holder(id); err != nil || device != 0 {
			return device != 0, err
		}
	}
	return false, nil
}

type applier struct {
	ctx context.Context
	tx  *sql.Tx
	o   Observation
}

func (a applier) exec(query string, args ...any) error {
	_, err := a.tx.ExecContext(a.ctx, query, args...)
	return err
}

// holder returns the latest device holding an identifier, or 0.
func (a applier) holder(id identifier) (int64, error) {
	var device int64
	err := a.tx.QueryRowContext(a.ctx, `SELECT device_id FROM device_identifiers
		WHERE kind = ? AND scope = ? AND value = ?
		ORDER BY last_seen DESC, first_seen DESC, id DESC LIMIT 1`, id.kind, id.scope, id.value).Scan(&device)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return device, err
}

func (a applier) resolve() (device int64, created bool, err error) {
	for _, ext := range a.o.ExternalIDs {
		found, err := a.holder(identifier{kind: extPrefix + ext.Kind, value: ext.Value})
		if err != nil {
			return 0, false, err
		}
		if device, err = a.link(device, found); err != nil {
			return 0, false, err
		}
	}
	// A device known by one strong identifier refuses a different one.
	if device != 0 {
		if ok, err := a.accepts(device); err != nil {
			return 0, false, err
		} else if !ok {
			return 0, false, errors.New("contradictory strong identifiers")
		}
	}

	if id, ok := a.o.macIdentifier(); ok {
		found, err := a.holder(id)
		if err != nil {
			return 0, false, err
		}
		if device != 0 {
			device, err = a.link(device, found)
			return device, false, err
		}
		if found != 0 {
			if ok, err := a.accepts(found); err != nil || ok {
				return found, false, err
			}
		}
	}
	if device != 0 {
		return device, false, nil
	}

	res, err := a.tx.ExecContext(a.ctx, "INSERT INTO devices (uuid) VALUES (?)", uuid.NewV4().String())
	if err != nil {
		return 0, false, err
	}
	device, err = res.LastInsertId()
	return device, true, err
}

// link merges found into device when found has no strong identifier of its
// own. Otherwise found stays separate, e.g. a laptop that used the same dock.
func (a applier) link(device, found int64) (int64, error) {
	if device == 0 || found == 0 || device == found {
		return max(device, found), nil
	}
	ids, err := a.externalIDs(found)
	if err != nil || len(ids) > 0 {
		return device, err
	}
	return a.merge(device, found, MergeIdentifier)
}

// accepts reports whether the observation contradicts no strong identifier.
func (a applier) accepts(device int64) (bool, error) {
	ids, err := a.externalIDs(device)
	if err != nil {
		return false, err
	}
	for _, ext := range a.o.ExternalIDs {
		if known, ok := ids[extPrefix+ext.Kind]; ok && known != ext.Value {
			return false, nil
		}
	}
	return true, nil
}

func (a applier) externalIDs(device int64) (map[string]string, error) {
	rows, err := a.tx.QueryContext(a.ctx,
		"SELECT kind, value FROM device_identifiers WHERE device_id = ? AND kind NOT IN (?, ?)", device, kindMAC, kindIP)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make(map[string]string)
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			return nil, err
		}
		ids[kind] = value
	}
	return ids, rows.Err()
}

// merge keeps the oldest device. The other row remains as a redirection so
// that its UUID, possibly already transmitted, stays explainable.
func (a applier) merge(x, y int64, rule string) (int64, error) {
	kept, gone := min(x, y), max(x, y)
	for _, step := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO device_identifiers (device_id, kind, scope, value, first_seen, last_seen)
			SELECT ?, kind, scope, value, first_seen, last_seen FROM device_identifiers WHERE device_id = ? ORDER BY id
			` + upsertIdentifier, []any{kept, gone}},
		{"DELETE FROM device_identifiers WHERE device_id = ?", []any{gone}},
		{`INSERT INTO observations (device_id, attribute, source, value, confidence, rule, first_observed, last_observed)
			SELECT ?, attribute, source, value, confidence, rule, first_observed, last_observed FROM observations WHERE device_id = ? ORDER BY id
			` + upsertObservation, []any{kept, gone}},
		{"DELETE FROM observations WHERE device_id = ?", []any{gone}},
		{`INSERT INTO device_services (device_id, type, instance, source, properties, first_observed, last_observed)
			SELECT ?, type, instance, source, properties, first_observed, last_observed FROM device_services WHERE device_id = ? ORDER BY id
			` + upsertService, []any{kept, gone}},
		{"DELETE FROM device_services WHERE device_id = ?", []any{gone}},
		{`INSERT INTO identification_attempts (device_id, protocol, at, outcome)
			SELECT ?, protocol, at, outcome FROM identification_attempts WHERE device_id = ?
			` + upsertAttempt, []any{kept, gone}},
		{"DELETE FROM identification_attempts WHERE device_id = ?", []any{gone}},
		{`UPDATE devices SET
			first_seen    = coalesce(min(devices.first_seen, g.first_seen), devices.first_seen, g.first_seen),
			last_seen     = coalesce(max(devices.last_seen, g.last_seen), devices.last_seen, g.last_seen),
			documented_at = coalesce(max(devices.documented_at, g.documented_at), devices.documented_at, g.documented_at)
			FROM devices AS g WHERE devices.id = ? AND g.id = ?`, []any{kept, gone}},
		{"UPDATE devices SET merged_into = ? WHERE merged_into = ?", []any{kept, gone}},
		{"UPDATE devices SET merged_into = ?, merge_rule = ? WHERE id = ?", []any{kept, rule, gone}},
	} {
		if err := a.exec(step.query, step.args...); err != nil {
			return 0, err
		}
	}
	return kept, nil
}

// Late observations extend a validity window without shortening it.
// Confidence and rule follow the most recent observation.
const (
	upsertIdentifier = `ON CONFLICT (kind, scope, value, device_id) DO UPDATE SET
		first_seen = min(first_seen, excluded.first_seen),
		last_seen  = max(last_seen, excluded.last_seen)`
	upsertObservation = `ON CONFLICT (device_id, attribute, source, value) DO UPDATE SET
		confidence     = iif(excluded.last_observed >= last_observed, excluded.confidence, confidence),
		rule           = iif(excluded.last_observed >= last_observed, excluded.rule, rule),
		first_observed = min(first_observed, excluded.first_observed),
		last_observed  = max(last_observed, excluded.last_observed)`
	// An announcement without details does not erase known ones.
	upsertService = `ON CONFLICT (device_id, type, instance, source) DO UPDATE SET
		properties     = iif(excluded.properties <> '{}' AND (properties = '{}' OR excluded.last_observed >= last_observed),
			excluded.properties, properties),
		first_observed = min(first_observed, excluded.first_observed),
		last_observed  = max(last_observed, excluded.last_observed)`
	upsertAttempt = `ON CONFLICT (device_id, protocol) DO UPDATE SET
		outcome = iif(excluded.at >= at, excluded.outcome, outcome),
		at      = max(at, excluded.at)`
)

func (a applier) record(device int64) error {
	now := a.o.ObservedAt.UnixMilli()
	var ids []identifier
	if id, ok := a.o.macIdentifier(); ok {
		ids = append(ids, id)
	}
	for _, ip := range a.o.IPs {
		ids = append(ids, identifier{kindIP, a.o.Segment, ip.String()})
	}
	for _, ext := range a.o.ExternalIDs {
		ids = append(ids, identifier{kind: extPrefix + ext.Kind, value: ext.Value})
	}
	for _, id := range ids {
		if err := a.exec(`INSERT INTO device_identifiers (device_id, kind, scope, value, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?) `+upsertIdentifier, device, id.kind, id.scope, id.value, now, now); err != nil {
			return err
		}
	}
	for _, attr := range a.o.Attributes {
		if err := a.exec(`INSERT INTO observations (device_id, attribute, source, value, confidence, rule, first_observed, last_observed)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) `+upsertObservation,
			device, attr.Name, a.o.Source, attr.Value, int(attr.Confidence), attr.Rule, now, now); err != nil {
			return err
		}
	}
	for _, s := range a.o.Services {
		properties := []byte("{}")
		if len(s.Properties) > 0 {
			var err error
			if properties, err = json.Marshal(s.Properties); err != nil {
				return err
			}
		}
		if err := a.exec(`INSERT INTO device_services (device_id, type, instance, source, properties, first_observed, last_observed)
			VALUES (?, ?, ?, ?, ?, ?, ?) `+upsertService,
			device, s.Type, s.Instance, a.o.Source, string(properties), now, now); err != nil {
			return err
		}
	}
	if t := a.o.Attempt; t != (Attempt{}) {
		if err := a.exec("INSERT INTO identification_attempts (device_id, protocol, at, outcome) VALUES (?, ?, ?, ?) "+upsertAttempt,
			device, t.Protocol, now, t.Outcome); err != nil {
			return err
		}
		if a.o.Kind == Documentary && len(a.o.Attributes)+len(a.o.Services) == 0 {
			return nil // a service that does not answer says nothing of the device
		}
	}
	if a.o.Kind == Documentary {
		return a.exec("UPDATE devices SET documented_at = max(coalesce(documented_at, ?1), ?1) WHERE id = ?2", now, device)
	}
	// The first sighting on the LAN makes a device new, not a mention in a
	// directory. A device merged since keeps its own event.
	if err := a.exec(`INSERT INTO events (uuid, type, device_id, at)
		SELECT ?, ?, id, ? FROM devices WHERE id = ? AND first_seen IS NULL ON CONFLICT (type, device_id) DO NOTHING`,
		uuid.NewV4().String(), EventDeviceNew, now, device); err != nil {
		return err
	}
	return a.exec(`UPDATE devices SET first_seen = min(coalesce(first_seen, ?1), ?1),
		last_seen = max(coalesce(last_seen, ?1), ?1) WHERE id = ?2`, now, device)
}

func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }
