//go:build !linux

package service

import "errors"

// System is only available on Linux.
func System() (Installer, error) {
	return Installer{}, errors.New("installation requires Linux and systemd")
}
