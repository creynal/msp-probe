package health

import "golang.org/x/sys/unix"

// MachineUptime returns the seconds since the machine started, suspension
// included, or nil if unknown. It does not depend on the date.
func MachineUptime() *int64 {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &t); err != nil {
		return nil
	}
	seconds := int64(t.Sec)
	return &seconds
}
