package service

import (
	"bufio"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/creynal/msp-probe/internal/config"
)

// Detect reads the network settings of this machine. It sends nothing.
func Detect() config.Detector {
	return config.Detector{
		Interface: func() string {
			f, err := os.Open("/proc/net/route")
			if err != nil {
				return ""
			}
			defer f.Close()
			return defaultInterface(f, ethernet)
		},
		Segments: func(interfaces []string) []string { return segments(interfaces, addresses) },
	}
}

func ethernet(name string) bool {
	i, err := net.InterfaceByName(name)
	return err == nil && i.Flags&net.FlagLoopback == 0 && len(i.HardwareAddr) == 6
}

func addresses(name string) (list []netip.Prefix) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := i.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			list = append(list, p)
		}
	}
	return list
}

// defaultInterface returns the interface of the preferred IPv4 default route,
// from the table of the kernel. It returns "" if there are several, or if it
// is not an Ethernet or Wi-Fi interface, for example a VPN.
func defaultInterface(routes io.Reader, usable func(name string) bool) string {
	name, best := "", int64(math.MaxInt64)
	for lines := bufio.NewScanner(routes); lines.Scan(); {
		f := strings.Fields(lines.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, flagsErr := strconv.ParseUint(f[3], 16, 32)
		metric, metricErr := strconv.ParseInt(f[6], 10, 64)
		const up, reject = 0x1, 0x200
		if flagsErr != nil || metricErr != nil || flags&up == 0 || flags&reject != 0 {
			continue
		}
		switch {
		case metric < best:
			name, best = f[0], metric
		case metric == best && f[0] != name:
			name = ""
		}
	}
	if name == "" || !usable(name) {
		return ""
	}
	return name
}

// segments returns the private IPv4 networks of the interfaces, without
// those that the configuration refuses.
func segments(interfaces []string, addresses func(string) []netip.Prefix) (list []string) {
	var found []netip.Prefix
	for _, name := range interfaces {
		for _, a := range addresses(name) {
			if p := a.Masked(); p.Addr().Is4() && p.Bits() <= 30 && config.ValidSegment(config.Prefix{Prefix: p}) {
				found = append(found, p)
			}
		}
	}
	// Segments may not overlap: the widest ones win.
	slices.SortStableFunc(found, func(a, b netip.Prefix) int { return a.Bits() - b.Bits() })
	var kept []netip.Prefix
	for _, p := range found {
		if !slices.ContainsFunc(kept, p.Overlaps) {
			kept = append(kept, p)
			list = append(list, p.String())
		}
	}
	return list
}
