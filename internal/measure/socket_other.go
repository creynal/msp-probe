//go:build !linux

package measure

import "syscall"

// prepare refuses to measure through an interface it cannot enforce.
func prepare(_ int, name string, _, _ bool) error {
	if name != "" {
		return syscall.ENODEV
	}
	return nil
}
