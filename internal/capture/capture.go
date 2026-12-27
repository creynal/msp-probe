// Package capture receives the Ethernet frames that the decoders understand.
// It never sends anything.
package capture

import (
	"errors"
	"net"
)

// ErrPermission means that the process lacks CAP_NET_RAW.
var ErrPermission = errors.New("droit CAP_NET_RAW manquant")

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
