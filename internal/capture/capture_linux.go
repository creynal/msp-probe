package capture

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/creynal/msp-probe/internal/health"
)

type handle struct {
	file *os.File
	raw  syscall.RawConn
	mac  net.HardwareAddr
}

// open creates a socket that receives nothing yet: its protocol is 0.
func open(name string) (int, *os.File, *net.Interface, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return 0, nil, nil, ErrPermission
	}
	if err != nil {
		return 0, nil, nil, fmt.Errorf("socket: %w", err)
	}
	file := os.NewFile(uintptr(fd), "packet:"+name)
	iface, err := net.InterfaceByName(name)
	switch {
	case err != nil:
		err = health.Fault(health.CauseInterface, "interface not found")
	case iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || len(iface.HardwareAddr) != 6:
		err = health.Fault(health.CauseInterface, "not an Ethernet interface")
	case iface.Flags&net.FlagUp == 0:
		err = health.Fault(health.CauseInterface, "interface down")
	}
	if err != nil {
		file.Close()
		return 0, nil, nil, err
	}
	return fd, file, iface, nil
}

type sender struct {
	file *os.File
	mac  net.HardwareAddr
}

// OpenSender prepares to emit on an Ethernet interface that is up.
func OpenSender(name string) (Sender, error) {
	fd, file, iface, err := open(name)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: iface.Index}); err != nil {
		file.Close()
		return nil, fmt.Errorf("binding to the interface: %w", err)
	}
	return &sender{file, iface.HardwareAddr}, nil
}

func (s *sender) Send(frame []byte) error { _, err := s.file.Write(frame); return err }
func (s *sender) MAC() net.HardwareAddr   { return s.mac }
func (s *sender) Close() error            { return s.file.Close() }

// Open starts listening on an Ethernet interface that is up.
func Open(name string) (_ Handle, err error) {
	fd, file, iface, err := open(name)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			file.Close()
		}
	}()

	program, err := bpf.Assemble(kernelFilter())
	if err != nil {
		return nil, err
	}
	filter := make([]unix.SockFilter, len(program))
	for i, ins := range program {
		filter[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		return nil, fmt.Errorf("capture filter: %w", err)
	}
	// ETH_P_ALL in network byte order.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8, Ifindex: iface.Index}); err != nil {
		return nil, fmt.Errorf("binding to the interface: %w", err)
	}
	// Neighbor solicitations use one multicast address per target. This only
	// configures the local card: nothing is sent, unlike an IGMP join, and
	// the unicast traffic of others stays out, unlike in promiscuous mode.
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
		&unix.PacketMreq{Ifindex: int32(iface.Index), Type: unix.PACKET_MR_ALLMULTI}); err != nil {
		return nil, fmt.Errorf("multicast reception: %w", err)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &handle{file: file, raw: raw, mac: iface.HardwareAddr}, nil
}

func (h *handle) MAC() net.HardwareAddr { return h.mac }
func (h *handle) Close() error          { return h.file.Close() }

func (h *handle) Read(buffer []byte) (int, error) {
	for {
		var n int
		var from unix.Sockaddr
		var failure error
		if err := h.raw.Read(func(fd uintptr) bool {
			n, from, failure = unix.Recvfrom(int(fd), buffer, 0)
			return !errors.Is(failure, unix.EAGAIN)
		}); err != nil {
			return 0, err
		}
		if errors.Is(failure, unix.EINTR) {
			continue
		}
		if errors.Is(failure, unix.ENETDOWN) || errors.Is(failure, unix.ENODEV) || errors.Is(failure, unix.ENXIO) {
			return 0, health.Fault(health.CauseInterface, failure.Error())
		}
		if failure != nil {
			return 0, failure
		}
		// The frames sent by this host prove nothing about the LAN.
		if link, ok := from.(*unix.SockaddrLinklayer); ok && link.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		return n, nil
	}
}

func (h *handle) Lost() (uint64, error) {
	var lost uint64
	var failure error
	err := h.raw.Control(func(fd uintptr) {
		var stats *unix.TpacketStats // reading resets the counters
		if stats, failure = unix.GetsockoptTpacketStats(int(fd), unix.SOL_PACKET, unix.PACKET_STATISTICS); failure == nil {
			lost = uint64(stats.Drops)
		}
	})
	return lost, errors.Join(err, failure)
}
