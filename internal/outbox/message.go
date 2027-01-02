// Package outbox queues what must reach the private API, in the transaction
// that changes the local state. The contract is docs/ingestion.md.
package outbox

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"time"
	"uuid"

	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
)

// SchemaVersion changes when a receiver could misread the messages.
const SchemaVersion = 1

// Event types.
const (
	TypeDeviceChanged = "device_changed"         // DeviceState
	TypeDeviceNew     = inventory.EventDeviceNew // DeviceNew
	TypeDeviceMerged  = "device_merged"          // DeviceMerged
	TypeLinkWindow    = "link_window"            // measure.Record
	TypeSample        = "snmp_sample"            // measure.Sample
	TypeThroughput    = "throughput"             // measure.Download
	TypeHealth        = "health"                 // Health
	TypeSnapshotPage  = "snapshot_page"          // SnapshotPage
)

// Batch is the body of a request.
type Batch struct {
	SchemaVersion int       `json:"schema_version"`
	ProbeUUID     uuid.UUID `json:"probe_uuid"`
	Customer      string    `json:"customer"` // slugs of the configuration, set when sending
	Site          string    `json:"site"`
	Stream        uuid.UUID `json:"stream"`
	SentAt        time.Time `json:"sent_at"`
	PublicIP      *PublicIP `json:"public_ip,omitempty"` // set when sending, nil if unknown
	Events        []Event   `json:"events"`
}

// PublicIP is how the Internet sees the probe when it sends. A zero address
// is unknown.
type PublicIP struct {
	V4 netip.Addr `json:"v4,omitzero"`
	V6 netip.Addr `json:"v6,omitzero"`
}

// Event keeps its identifier and number however many times it is sent.
type Event struct {
	ID   uuid.UUID       `json:"id"`
	Seq  int64           `json:"seq"`
	Type string          `json:"type"`
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

// Response is the only body expected from the API. The events it does not
// mention stay in the queue.
type Response struct {
	SchemaVersion int         `json:"schema_version"`
	Accepted      []uuid.UUID `json:"accepted"`
	Rejected      []Rejection `json:"rejected"`
}

// Rejection is final: the event will not be sent again.
type Rejection struct {
	ID   uuid.UUID `json:"id"`
	Code string    `json:"code"`
}

// Rejection codes.
const (
	RejectInvalid     = "invalid"
	RejectUnsupported = "unsupported_type"
	RejectTooLarge    = "too_large"
)

// DeviceState is everything the API knows about a device: it replaces the
// previous one.
type DeviceState struct {
	UUID         uuid.UUID              `json:"uuid"`
	Type         string                 `json:"type"`
	State        inventory.State        `json:"state"`
	FirstSeen    *time.Time             `json:"first_seen"`
	LastSeen     *time.Time             `json:"last_seen"`
	DocumentedAt *time.Time             `json:"documented_at"`
	Interfaces   []Interface            `json:"interfaces"`
	Addresses    []Address              `json:"addresses"`
	ExternalIDs  []inventory.ExternalID `json:"external_ids"`
	Attributes   map[string]Attribute   `json:"attributes"`
	Roles        []string               `json:"roles"`
	Services     []string               `json:"services"`  // types only: an instance often names a person
	Truncated    bool                   `json:"truncated"` // a list was too long
}

// Interface is a network card.
type Interface struct {
	MAC     string `json:"mac"`
	Private bool   `json:"private"`
	Segment string `json:"segment,omitempty"`
	Shared  bool   `json:"shared"`
}

// Address is an IP address in use.
type Address struct {
	IP       string `json:"ip"`
	Segment  string `json:"segment"`
	Conflict bool   `json:"conflict"`
}

// Attribute is a retained value and its provenance.
type Attribute struct {
	Fact
	Rule       string    `json:"rule"`
	ObservedAt time.Time `json:"observed_at"`
	Conflicts  []Fact    `json:"conflicts,omitempty"`
}

// Fact is a value reported by a source.
type Fact struct {
	Value      string `json:"value"`
	Source     string `json:"source"`
	Confidence string `json:"confidence"`
}

// DeviceNew announces the first sighting of a device on the LAN.
type DeviceNew struct {
	Device    uuid.UUID `json:"device"`
	FirstSeen time.Time `json:"first_seen"`
}

// DeviceMerged says that two devices were the same.
type DeviceMerged struct {
	Device uuid.UUID `json:"device"` // no longer used
	Into   uuid.UUID `json:"into"`
	Rule   string    `json:"rule,omitempty"` // absent for a merge made by an older version
}

// Health is the state of the probe itself.
type Health struct {
	Service    health.Service     `json:"service"`
	Collectors []health.Collector `json:"collectors"`
	Queue      Counts             `json:"queue"` // before this event
	Storage    health.Storage     `json:"storage"`
}

// Counts describes the queue.
type Counts struct {
	Pending  int `json:"pending"`
	Rejected int `json:"rejected"`
}

// SnapshotPage is a part of the whole inventory. The pages of a snapshot
// have consecutive numbers.
type SnapshotPage struct {
	Snapshot uuid.UUID     `json:"snapshot"`
	Page     int           `json:"page"` // from 1
	Pages    int           `json:"pages"`
	Devices  []DeviceState `json:"devices"`
}

const (
	maxInterfaces = 16
	maxAddresses  = 16
	maxExternal   = 8
	maxRoles      = 16
	maxServices   = 32
	maxConflicts  = 5
	// addressMemory is how long an address counts after its last use, on
	// the clock of the device: a silent device keeps its addresses.
	addressMemory = 24 * time.Hour
)

// attributes leaves out the raw evidence used by the classification.
var attributes = []string{inventory.AttrName, inventory.AttrType, inventory.AttrVendor, inventory.AttrModel, inventory.AttrOS, inventory.AttrOSVersion,
	inventory.AttrSerial, inventory.AttrSwitchPort, inventory.AttrVLAN, inventory.AttrNeighborIPs}

func describe(d inventory.Device) DeviceState {
	s := DeviceState{UUID: d.UUID, Type: d.Type, State: d.State, FirstSeen: d.FirstSeen, LastSeen: d.LastSeen, DocumentedAt: d.DocumentedAt,
		Interfaces: []Interface{}, Addresses: []Address{}, ExternalIDs: []inventory.ExternalID{}, Attributes: make(map[string]Attribute)}

	// The latest arrivals are kept: unlike the last use, their order does
	// not change each time a known one is confirmed.
	cards := slices.Clone(d.Interfaces)
	slices.SortFunc(cards, func(a, b inventory.Interface) int {
		return cmp.Or(b.FirstSeen.Compare(a.FirstSeen), cmp.Compare(a.MAC, b.MAC), cmp.Compare(a.Segment, b.Segment))
	})
	for _, c := range limit(cards, maxInterfaces, &s.Truncated) {
		s.Interfaces = append(s.Interfaces, Interface{c.MAC, c.Private, c.Segment, c.Shared})
	}
	slices.SortFunc(s.Interfaces, func(a, b Interface) int { return cmp.Or(cmp.Compare(a.MAC, b.MAC), cmp.Compare(a.Segment, b.Segment)) })

	used := slices.DeleteFunc(slices.Clone(d.Addresses), func(a inventory.Address) bool {
		return a.Reassigned || d.LastSeen != nil && d.LastSeen.Sub(a.LastSeen) > addressMemory
	})
	slices.SortFunc(used, func(a, b inventory.Address) int {
		return cmp.Or(b.FirstSeen.Compare(a.FirstSeen), cmp.Compare(a.IP, b.IP), cmp.Compare(a.Segment, b.Segment))
	})
	for _, a := range limit(used, maxAddresses, &s.Truncated) {
		s.Addresses = append(s.Addresses, Address{a.IP, a.Segment, a.Conflict})
	}
	slices.SortFunc(s.Addresses, func(a, b Address) int {
		x, _ := netip.ParseAddr(a.IP)
		y, _ := netip.ParseAddr(b.IP)
		return cmp.Or(x.Compare(y), cmp.Compare(a.Segment, b.Segment))
	})

	s.ExternalIDs = append(s.ExternalIDs, limit(d.ExternalIDs, maxExternal, &s.Truncated)...)
	for _, name := range attributes {
		v, ok := d.Attributes[name]
		if !ok {
			continue
		}
		a := Attribute{Fact: fact(v.Evidence), Rule: v.Rule, ObservedAt: v.ObservedAt}
		for _, c := range v.Conflicts {
			a.Conflicts = append(a.Conflicts, fact(c))
		}
		slices.SortFunc(a.Conflicts, func(a, b Fact) int {
			return cmp.Or(cmp.Compare(a.Value, b.Value), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Confidence, b.Confidence))
		})
		a.Conflicts = limit(slices.Compact(a.Conflicts), maxConflicts, &s.Truncated)
		s.Attributes[name] = a
	}
	roles, services := []string{}, []string{}
	for _, r := range d.Roles {
		roles = append(roles, r.Value)
	}
	for _, v := range d.Services {
		services = append(services, v.Type)
	}
	slices.Sort(roles)
	slices.Sort(services)
	s.Roles = limit(slices.Compact(roles), maxRoles, &s.Truncated)
	s.Services = limit(slices.Compact(services), maxServices, &s.Truncated)
	return s
}

func limit[T any](list []T, n int, truncated *bool) []T {
	if len(list) <= n {
		return list
	}
	*truncated = true
	return list[:n]
}

func fact(e inventory.Evidence) Fact {
	confidence, _ := e.Confidence.MarshalText()
	return Fact{e.Value, e.Source, string(confidence)}
}

// digest ignores the dates: a confirmation is not a change.
func (s DeviceState) digest() (string, error) {
	s.FirstSeen, s.LastSeen, s.DocumentedAt = nil, nil, nil
	undated := make(map[string]Attribute, len(s.Attributes))
	for name, a := range s.Attributes {
		a.ObservedAt = time.Time{}
		undated[name] = a
	}
	s.Attributes = undated
	text, err := json.Marshal(s) // map keys are sorted
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:]), err
}
