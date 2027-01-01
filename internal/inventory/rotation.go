package inventory

import (
	"database/sql"
	"regexp"
	"time"
)

// Rules of a merge, sent to the API.
const (
	MergeIdentifier = "strong_identifier"    // an observation linked both devices
	MergePrivateMAC = "private_mac_rotation" // deduced, see applier.rotated
)

const (
	// rotationGap is the longest silence between the former address and the
	// new one: a restart, not an address granted again much later.
	rotationGap = time.Hour
	// rotationDoubt is how long the former address must stay silent once the
	// new one is there. Longer than the interval between two writes.
	rotationDoubt = 30 * time.Minute
	// rotationServices is the number of announced services in common.
	rotationServices = 2
)

// genericName matches the names that many devices carry, numbered or not.
var genericName = regexp.MustCompile(`^(the-|my-)?(iphone|ipad|ipod|watch|apple-?watch|apple-?tv|homepod|mac|imac|mac-?mini|mac-?pro|mac-?studio|mac-?book|mac-?book-?(air|pro)|` +
	`android|galaxy|pixel|phone|smartphone|tablet|laptop|desktop|computer|pc|workstation|server|nas|router|gateway|box|camera|printer|tv|` +
	`localhost|host|client|device|hub|unknown|linux|debian|ubuntu|raspberrypi|openwrt|esp|espressif|wlan|eth)[-_ ]?\(?\d*\)?$`)

// rotated merges the device with the one that it replaces when only its
// private MAC address changed. No clue is enough alone: the same precise name
// and services, announced by the device itself, on the same IPv4 address,
// taken soon after the former MAC address fell silent for good. In doubt,
// both devices stay.
func (a applier) rotated(device int64) (int64, error) {
	id, ok := a.o.macIdentifier()
	if !ok || id.scope == "" || a.o.Kind != Presence {
		return device, nil
	}
	// Only private MAC addresses have a scope, so an identifier without one,
	// other than an IP address, is a public MAC address or a strong one.
	const candidates = `SELECT DISTINCT o.id FROM devices n
		JOIN device_identifiers ni ON ni.device_id = n.id AND ni.kind = 'ip' AND ni.scope = ?2
			AND ni.value NOT LIKE '%:%' AND ni.value NOT LIKE '169.254.%'
		JOIN device_identifiers oi ON oi.kind = 'ip' AND oi.scope = ni.scope AND oi.value = ni.value AND oi.device_id <> n.id
		JOIN devices o ON o.id = oi.device_id
		WHERE n.id = ?1 AND n.last_seen >= n.first_seen + ?4
			AND o.last_seen < n.first_seen AND n.first_seen <= o.last_seen + ?3
			AND ni.first_seen <= o.last_seen + ?3 AND oi.last_seen >= o.last_seen - ?3
			AND NOT EXISTS (SELECT 1 FROM device_identifiers x WHERE x.device_id IN (n.id, o.id) AND x.kind <> 'ip' AND x.scope <> ?2)
			AND NOT EXISTS (SELECT 1 FROM device_identifiers x WHERE x.kind = 'ip' AND x.scope = oi.scope AND x.value = oi.value
				AND x.device_id NOT IN (n.id, o.id) AND x.last_seen >= oi.last_seen)`
	var former int64
	found := 0
	if err := each(a.ctx, a.tx, candidates, func(rows *sql.Rows) error {
		found++
		return rows.Scan(&former)
	}, device, id.scope, rotationGap.Milliseconds(), rotationDoubt.Milliseconds()); err != nil || found != 1 {
		return device, err
	}
	if same, err := a.sameAnnouncements(former, device); err != nil || !same {
		return device, err
	}
	return a.merge(former, device, MergePrivateMAC)
}

// sameAnnouncements compares what two devices say of themselves.
func (a applier) sameAnnouncements(x, y int64) (bool, error) {
	var services int
	if err := a.tx.QueryRowContext(a.ctx, `SELECT count(DISTINCT type) FROM device_services
		WHERE device_id = ? AND type IN (SELECT type FROM device_services WHERE device_id = ?)`, x, y).Scan(&services); err != nil || services < rotationServices {
		return false, err
	}

	// What is known of both must have a value in common.
	type pair struct{ x, y map[string]bool }
	known := make(map[string]pair)
	if err := each(a.ctx, a.tx, `SELECT device_id, attribute, value FROM observations WHERE device_id IN (?, ?)
		AND (attribute IN ('model', 'vendor', 'os', 'dhcp_vendor_class', 'dhcp_parameters')
			OR attribute = 'name' AND source IN ('dhcp', 'llmnr', 'netbios', 'mdns', 'lldp'))`, func(rows *sql.Rows) error {
		var device int64
		var attribute, value string
		if err := rows.Scan(&device, &attribute, &value); err != nil {
			return err
		}
		if attribute == AttrName && randomName.MatchString(value) {
			return nil
		}
		p, ok := known[attribute]
		if !ok {
			p = pair{make(map[string]bool), make(map[string]bool)}
			known[attribute] = p
		}
		side := p.x
		if device == y {
			side = p.y
		}
		side[comparisonKey(attribute, value)] = true
		return nil
	}, x, y); err != nil {
		return false, err
	}
	var name string
	for attribute, p := range known {
		common := false
		for value := range p.x {
			if p.y[value] && (attribute != AttrName || !genericName.MatchString(value)) {
				common = true
				if attribute == AttrName {
					name = value
				}
			}
		}
		if !common && len(p.x) > 0 && len(p.y) > 0 {
			return false, nil
		}
	}
	if name == "" {
		return false, nil
	}

	// A name that another device carried meanwhile designates neither.
	shared := false
	err := each(a.ctx, a.tx, `SELECT o.value FROM observations o JOIN devices d ON d.id = o.device_id
		WHERE o.attribute = 'name' AND d.id NOT IN (?1, ?2)
			AND max(coalesce(d.last_seen, 0), coalesce(d.documented_at, 0)) >= (SELECT min(first_seen) FROM devices WHERE id IN (?1, ?2))`,
		func(rows *sql.Rows) error {
			var value string
			err := rows.Scan(&value)
			shared = shared || comparisonKey(AttrName, value) == name
			return err
		}, x, y)
	return !shared, err
}
