package health

import "os"

// clockSetFile is created by systemd-timesyncd once it has set the time, and
// disappears when the machine stops.
const clockSetFile = "/run/systemd/timesync/synchronized"

// ClockSet tells that the time was set since the machine started. False if
// unknown, e.g. with another time service. Asking the kernel is not possible:
// the isolation of the service forbids the clock calls, even to read.
func ClockSet() bool {
	_, err := os.Stat(clockSetFile)
	return err == nil
}
