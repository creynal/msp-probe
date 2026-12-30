// Package capture receives the Ethernet frames that the decoders understand.
// Sending needs a separate Sender, never opened in passive operation.
package capture

import (
	"net"
	"net/netip"

	"github.com/creynal/msp-probe/internal/health"
)

// ErrPermission means that the process lacks CAP_NET_RAW.
var ErrPermission = health.Fault(health.CausePermission, "missing CAP_NET_RAW capability")

// MaxFrame is the capture limit. A longer frame arrives truncated, and the
// decoders refuse it.
const MaxFrame = 2048

// Handle receives the frames of one interface.
type Handle interface {
	// Read blocks until a frame arrives, or fails once closed.
	Read(buffer []byte) (int, error)
	// Lost returns the frames dropped by the kernel since the last call.
	Lost() (uint64, error)
	// MAC is the address of the interface itself.
	MAC() net.HardwareAddr
	Close() error
}

// Sender emits frames on one interface. It receives nothing.
type Sender interface {
	Send(frame []byte) error
	MAC() net.HardwareAddr
	Close() error
}

// Addresses returns the current addresses of a local interface.
func Addresses(name string) ([]netip.Prefix, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, health.Fault(health.CauseInterface, "interface not found")
	}
	list, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, a := range list {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, nil
}
