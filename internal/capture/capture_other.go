//go:build !linux

package capture

import (
	"errors"
	"runtime"
)

// Open is only implemented on Linux.
func Open(string) (Handle, error) {
	return nil, errors.New("capture unavailable on " + runtime.GOOS + ", Linux required")
}

// OpenSender is only implemented on Linux.
func OpenSender(string) (Sender, error) {
	return nil, errors.New("sending unavailable on " + runtime.GOOS + ", Linux required")
}
