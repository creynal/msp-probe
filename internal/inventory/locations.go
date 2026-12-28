package inventory

import (
	"context"
	"database/sql"
	"net/netip"
	"time"
)

// Location is the current holder of an IP address.
type Location struct {
	Segment  string
	IP       netip.Addr
	MAC      string    // an interface that leads back to the device
	LastSeen time.Time // of the device
	Name     string    // latest one announced by the device itself, or ""
	NameAt   time.Time
	Account  string // identifier given by the directory, or ""
	// AccountAt is when it was last confirmed. An older name may have been
	// announced by another device sharing the card.
	AccountAt time.Time
}

// Locations lists the current addresses of the devices seen on the LAN.
// An address or a card that moved to another device is left out.
func Locations(ctx context.Context, tx *sql.Tx) ([]Location, error) {
	type dated struct {
		value string
		at    time.Time
	}
	latest := func(query string) (map[int64]dated, error) {
		found := make(map[int64]dated)
		return found, each(ctx, tx, query, func(rows *sql.Rows) error {
			var device, at int64
			var value string
			err := rows.Scan(&device, &value, &at)
			found[device] = dated{value, fromMillis(at)}
			return err
		})
	}
	names, err := latest(`SELECT device_id, value, max(last_observed) FROM observations
		WHERE attribute = 'name' AND source IN ('dhcp', 'llmnr', 'netbios', 'mdns', 'lldp') GROUP BY device_id`)
	if err != nil {
		return nil, err
	}
	accounts, err := latest("SELECT device_id, value, max(last_seen) FROM device_identifiers WHERE kind = '" + extPrefix + IDDirectory + "' GROUP BY device_id")
	if err != nil {
		return nil, err
	}
	var list []Location
	// The bare column m.value comes from the row with the greatest last_seen,
	// which SQLite guarantees for a single max().
	err = each(ctx, tx, `WITH current AS (
			SELECT device_id, kind, scope, value, last_seen, row_number() OVER (
				PARTITION BY kind, scope, value ORDER BY last_seen DESC, first_seen DESC, id DESC) AS rank
			FROM device_identifiers WHERE kind IN ('mac', 'ip'))
		SELECT i.device_id, i.scope, i.value, m.value, d.last_seen, max(m.last_seen)
		FROM current AS i
		JOIN current AS m ON m.device_id = i.device_id AND m.kind = 'mac' AND m.rank = 1 AND m.scope IN ('', i.scope)
		JOIN devices AS d ON d.id = i.device_id
		WHERE i.kind = 'ip' AND i.rank = 1 AND d.last_seen IS NOT NULL
		GROUP BY i.scope, i.value ORDER BY i.device_id, i.scope, i.value`,
		func(rows *sql.Rows) error {
			var l Location
			var ip string
			var device, last, unused int64
			if err := rows.Scan(&device, &l.Segment, &ip, &l.MAC, &last, &unused); err != nil {
				return err
			}
			var err error
			l.IP, err = netip.ParseAddr(ip)
			l.LastSeen = fromMillis(last)
			l.Name, l.NameAt = names[device].value, names[device].at
			l.Account, l.AccountAt = accounts[device].value, accounts[device].at
			list = append(list, l)
			return err
		})
	return list, err
}
