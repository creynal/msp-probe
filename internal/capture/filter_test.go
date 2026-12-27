package capture

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
)

func TestFilter(t *testing.T) {
	if _, err := bpf.Assemble(kernelFilter()); err != nil {
		t.Fatal(err)
	}
	vm, err := bpf.NewVM(frameFilter())
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, frame []byte, want bool) {
		t.Helper()
		n, err := vm.Run(frame)
		if err != nil {
			t.Fatal(err)
		}
		if got := n > 0; got != want {
			t.Errorf("%s: accepted = %v, want %v", name, got, want)
		}
	}

	// Every reference frame is useful to the decoders.
	f, err := os.Open("../../testdata/box-seule/frames.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	byKind := make(map[string][]byte)
	comment := ""
	for lines := bufio.NewScanner(f); lines.Scan(); {
		line := lines.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			comment = line
			continue
		}
		_, text, _ := strings.Cut(line, " ")
		frame, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		check(comment, frame, true)
		switch {
		case frame[12] == 0x86:
			byKind["ndp"] = frame
		case frame[12] == 0x08 && frame[13] == 0 && bytes.HasPrefix(frame, []byte{1, 0, 0x5e}):
			byKind["mdns"] = frame
		case frame[12] == 0x08 && frame[13] == 0:
			byKind["dhcp"] = frame
		}
	}

	change := func(kind string, offset int, value ...byte) []byte {
		frame := bytes.Clone(byKind[kind])
		copy(frame[offset:], value)
		return frame
	}
	// IPv4 options move the UDP header.
	withOptions := change("dhcp", 14, 0x46)
	withOptions = append(append(bytes.Clone(withOptions[:34]), 1, 1, 1, 1), withOptions[34:]...)
	check("ip options", withOptions, true)
	mdns6 := change("ndp", 20, 17)
	copy(mdns6[38:], []byte{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb})
	copy(mdns6[56:], []byte{0x14, 0xe9})
	check("ipv6 mdns", mdns6, true)

	for name, frame := range map[string][]byte{
		"empty":             {},
		"unknown ethertype": change("dhcp", 12, 0x88, 0xb5),
		"tagged frame":      change("dhcp", 12, 0x81, 0x00),
		"tcp":               change("dhcp", 23, 6),
		"fragment":          change("dhcp", 20, 0x20),
		"later fragment":    change("dhcp", 20, 0, 1),
		"dns":               change("dhcp", 36, 0, 53),
		"unicast mdns":      change("mdns", 30, 192, 168, 1, 1),
		"echo request":      change("ndp", 54, 128),
		"redirect":          change("ndp", 54, 137),
		"ipv6 tcp":          change("ndp", 20, 6),
		"cut in the header": byKind["dhcp"][:30],
	} {
		check(name, frame, false)
	}
	otherGroup := bytes.Clone(mdns6)
	otherGroup[53] = 0xfc
	check("ipv6 llmnr group", otherGroup, false)
}
