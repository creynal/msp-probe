package outbox

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestPublicIPFormat(t *testing.T) {
	v4, v6 := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")
	for want, ip := range map[string]*PublicIP{
		`"public_ip":{"v4":"203.0.113.7","v6":"2001:db8::7"},"events"`: {V4: v4, V6: v6},
		`"public_ip":{"v4":"203.0.113.7"},"events"`:                    {V4: v4},
		`"public_ip":{"v6":"2001:db8::7"},"events"`:                    {V6: v6},
	} {
		text, err := json.Marshal(Batch{PublicIP: ip})
		if err != nil || !strings.Contains(string(text), want) {
			t.Errorf("%s, %v, want %s", text, err, want)
		}
	}
	if text, err := json.Marshal(Batch{}); err != nil || strings.Contains(string(text), "public_ip") {
		t.Errorf("unknown address: %s, %v", text, err)
	}
}
