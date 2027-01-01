package health

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestMachineUptime(t *testing.T) {
	text, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Skip(err)
	}
	whole, _, _ := strings.Cut(string(text), ".")
	want, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if got := MachineUptime(); got == nil || *got < want || *got > want+5 {
		t.Errorf("uptime %v, want %d s", got, want)
	}
}
