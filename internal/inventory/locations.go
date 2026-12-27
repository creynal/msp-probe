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
}

// Locations lists the current addresses of the devices seen on the LAN.
// An address or a card that moved to another device is left out.
func Locations(ctx context.Context, tx *sql.Tx) ([]Location, error) {
	var list []Location
	// The bare column m.value comes from the row with the greatest last_seen,
	// which SQLite guarantees for a single max().
	err := each(ctx, tx, `WITH current AS (
			SELECT device_id, kind, scope, value, last_seen, row_number() OVER (
				PARTITION BY kind, scope, value ORDER BY last_seen DESC, first_seen DESC, id DESC) AS rank
			FROM device_identifiers WHERE kind IN ('mac', 'ip'))
		SELECT i.scope, i.value, m.value, d.last_seen, max(m.last_seen)
		FROM current AS i
		JOIN current AS m ON m.device_id = i.device_id AND m.kind = 'mac' AND m.rank = 1 AND m.scope IN ('', i.scope)
		JOIN devices AS d ON d.id = i.device_id
		WHERE i.kind = 'ip' AND i.rank = 1 AND d.last_seen IS NOT NULL
		GROUP BY i.scope, i.value ORDER BY i.device_id, i.scope, i.value`,
		func(rows *sql.Rows) error {
			var l Location
			var ip string
			var last, unused int64
			if err := rows.Scan(&l.Segment, &ip, &l.MAC, &last, &unused); err != nil {
				return err
			}
			var err error
			l.IP, err = netip.ParseAddr(ip)
			l.LastSeen = fromMillis(last)
			list = append(list, l)
			return err
		})
	return list, err
}
