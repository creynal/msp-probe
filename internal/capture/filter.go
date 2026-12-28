package capture

import "golang.org/x/net/bpf"

// Offsets in an Ethernet frame carrying IP without a VLAN tag.
const (
	offEtherType  = 12
	offIPv4       = 14
	offIPv4Flags  = 20
	offIPv4Proto  = 23
	offIPv4Dst    = 30
	offIPv6Next   = 20
	offIPv6Dst    = 38
	offIPv6UDPDst = 56
	offICMPv6Type = 54
)

var (
	accept = bpf.RetConstant{Val: MaxFrame}
	drop   = bpf.RetConstant{Val: 0}
)

// when runs body, which must end with a return, if the loaded value matches.
func when(value uint32, body ...bpf.Instruction) []bpf.Instruction {
	return append([]bpf.Instruction{bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: value, SkipTrue: uint8(len(body))}}, body...)
}

// require drops the frame unless the loaded value satisfies the condition.
func require(cond bpf.JumpTest, value uint32) []bpf.Instruction {
	return []bpf.Instruction{bpf.JumpIf{Cond: cond, Val: value, SkipTrue: 1}, drop}
}

func load(offset uint32, size int) []bpf.Instruction {
	return []bpf.Instruction{bpf.LoadAbsolute{Off: offset, Size: size}}
}

func join(parts ...[]bpf.Instruction) []bpf.Instruction {
	var all []bpf.Instruction
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}

func group4(address uint32) []bpf.Instruction {
	return join(load(offIPv4Dst, 4), require(bpf.JumpEqual, address), []bpf.Instruction{accept})
}

// group6 checks the end of an address known to start with ff02::.
func group6(end uint32) []bpf.Instruction {
	return join(load(offIPv6Dst+12, 4), require(bpf.JumpEqual, end), []bpf.Instruction{accept})
}

var broadcast = join(
	load(0, 4), require(bpf.JumpEqual, 0xffffffff),
	load(4, 2), require(bpf.JumpEqual, 0xffff),
	[]bpf.Instruction{accept},
)

// frameFilter keeps ARP, DHCPv4, NDP, LLDP, broadcast NetBIOS and multicast
// mDNS, LLMNR and SSDP. The kernel applies it, so other traffic never reaches
// the process. The decoders check again.
func frameFilter() []bpf.Instruction {
	ipv4 := join(
		load(offIPv4Proto, 1), require(bpf.JumpEqual, 17),
		load(offIPv4Flags, 2), require(bpf.JumpBitsNotSet, 0x3fff), // no fragment
		[]bpf.Instruction{bpf.LoadMemShift{Off: offIPv4}, bpf.LoadIndirect{Off: offIPv4 + 2, Size: 2}},
		when(67, accept),
		when(68, accept),
		when(5353, group4(0xe00000fb)...),
		when(5355, group4(0xe00000fc)...),
		when(1900, group4(0xeffffffa)...),
		when(137, broadcast...),
		when(138, broadcast...),
		[]bpf.Instruction{drop},
	)
	ndp := join(
		load(offICMPv6Type, 1),
		require(bpf.JumpGreaterOrEqual, 133), require(bpf.JumpLessOrEqual, 136),
		[]bpf.Instruction{accept},
	)
	ipv6 := join(
		load(offIPv6Next, 1),
		when(58, ndp...),
		require(bpf.JumpEqual, 17),
		load(offIPv6Dst, 4), require(bpf.JumpEqual, 0xff020000),
		load(offIPv6Dst+4, 4), require(bpf.JumpEqual, 0),
		load(offIPv6Dst+8, 4), require(bpf.JumpEqual, 0),
		load(offIPv6UDPDst, 2),
		when(5353, group6(0xfb)...),
		when(5355, group6(0x10003)...),
		when(1900, group6(0xc)...),
		[]bpf.Instruction{drop},
	)
	return join(
		load(offEtherType, 2),
		when(0x0806, accept),
		when(0x88cc, accept),
		when(0x0800, ipv4...),
		when(0x86dd, ipv6...),
		[]bpf.Instruction{drop},
	)
}

// kernelFilter also drops tagged frames. The kernel moves the VLAN tag out
// of the frame: without this check they would look like untagged ones and
// their senders would be attributed to the wrong segment.
func kernelFilter() []bpf.Instruction {
	return join(
		[]bpf.Instruction{bpf.LoadExtension{Num: bpf.ExtVLANTagPresent}},
		require(bpf.JumpEqual, 0),
		frameFilter(),
	)
}
