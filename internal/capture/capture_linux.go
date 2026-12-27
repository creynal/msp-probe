package capture

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type handle struct {
	file *os.File
	raw  syscall.RawConn
	mac  net.HardwareAddr
}

// Open starts listening on an Ethernet interface that is up.
func Open(name string) (_ Handle, err error) {
	// Protocol 0 receives nothing until the filter is in place.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return nil, ErrPermission
	}
	if err != nil {
		return nil, fmt.Errorf("socket de capture : %w", err)
	}
	file := os.NewFile(uintptr(fd), "capture:"+name)
	defer func() {
		if err != nil {
			file.Close()
		}
	}()

	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, errors.New("interface introuvable")
	}
	if iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || len(iface.HardwareAddr) != 6 {
		return nil, errors.New("interface non Ethernet")
	}
	if iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("interface inactive")
	}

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
		return nil, fmt.Errorf("filtre de capture : %w", err)
	}
	// ETH_P_ALL in network byte order.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8, Ifindex: iface.Index}); err != nil {
		return nil, fmt.Errorf("liaison à l'interface : %w", err)
	}
	// Neighbor solicitations use one multicast address per target. This only
	// configures the local card: nothing is sent, unlike an IGMP join, and
	// the unicast traffic of others stays out, unlike in promiscuous mode.
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
		&unix.PacketMreq{Ifindex: int32(iface.Index), Type: unix.PACKET_MR_ALLMULTI}); err != nil {
		return nil, fmt.Errorf("réception multicast : %w", err)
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
