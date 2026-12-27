//go:build !linux

package capture

import (
	"errors"
	"runtime"
)

// Open is only implemented on Linux.
func Open(string) (Handle, error) {
	return nil, errors.New("capture indisponible sur " + runtime.GOOS + ", Linux requis")
}

// OpenSender is only implemented on Linux.
func OpenSender(string) (Sender, error) {
	return nil, errors.New("émission indisponible sur " + runtime.GOOS + ", Linux requis")
}
