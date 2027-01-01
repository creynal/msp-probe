//go:build !linux

package health

// MachineUptime is only known on Linux.
func MachineUptime() *int64 { return nil }
