package inventory

import (
	"context"
	"database/sql"
	"net/netip"
	"time"
	"uuid"
)

// Attempts returns when each service of each device was last contacted.
func Attempts(ctx context.Context, tx *sql.Tx) (map[uuid.UUID]map[string]time.Time, error) {
	found := make(map[uuid.UUID]map[string]time.Time)
	return found, each(ctx, tx, "SELECT d.uuid, a.protocol, a.at FROM identification_attempts a JOIN devices d ON d.id = a.device_id",
		func(rows *sql.Rows) error {
			var text, protocol string
			var at int64
			if err := rows.Scan(&text, &protocol, &at); err != nil {
				return err
			}
			id, err := uuid.Parse(text)
			if found[id] == nil {
				found[id] = make(map[string]time.Time)
			}
			found[id][protocol] = fromMillis(at)
			return err
		})
}

// CountAttempts counts the last contacts by outcome, without naming a device.
func CountAttempts(ctx context.Context, tx *sql.Tx) (map[string]int, error) {
	found := make(map[string]int)
	return found, each(ctx, tx, "SELECT outcome, count(*) FROM identification_attempts GROUP BY outcome", func(rows *sql.Rows) error {
		var outcome string
		var n int
		err := rows.Scan(&outcome, &n)
		found[outcome] = n
		return err
	})
}

// Holds reports whether an address is still used by the device that has this
// network card.
func Holds(ctx context.Context, tx *sql.Tx, segment, mac string, ip netip.Addr) (bool, error) {
	a := applier{ctx: ctx, tx: tx, o: Observation{MAC: mac, Segment: segment}}
	card, _ := a.o.macIdentifier()
	byCard, err := a.holder(card)
	if err != nil {
		return false, err
	}
	byIP, err := a.holder(identifier{kindIP, segment, ip.String()})
	return byCard != 0 && byCard == byIP, err
}
