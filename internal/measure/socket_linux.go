package measure

import "golang.org/x/sys/unix"

// prepare binds a socket to an interface and asks for the errors reported
// by the network, which a socket ignores by default.
func prepare(fd int, name string, v6, errorQueue bool) error {
	if name != "" {
		if err := unix.BindToDevice(fd, name); err != nil {
			return err
		}
	}
	if !errorQueue {
		return nil
	}
	if v6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1)
}
