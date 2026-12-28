package main

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/creynal/msp-probe/internal/decode"
	"github.com/creynal/msp-probe/internal/health"
	"github.com/creynal/msp-probe/internal/inventory"
	"github.com/creynal/msp-probe/internal/store"
)

var update = flag.Bool("update", false, "réécrire les fichiers inventory.json de testdata")

const boxDir = "../../testdata/box-seule"

func setClock(t *testing.T, now time.Time) {
	t.Helper()
	previous := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = previous })
}

type sighting struct {
	at    time.Time
	frame []byte
}

func readFrames(t *testing.T, path string) []sighting {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var list []sighting
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line := lines.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		date, text, _ := strings.Cut(line, " ")
		at, err := time.Parse(time.RFC3339, date)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, sighting{at, frame})
	}
	if err := lines.Err(); err != nil || len(list) == 0 {
		t.Fatalf("%d frames read: %v", len(list), err)
	}
	return list
}

var anyUUID = regexp.MustCompile(`"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"`)

// stableUUIDs numbers the random UUIDs in their order of appearance.
func stableUUIDs(text string) string {
	names := make(map[string]string)
	return anyUUID.ReplaceAllStringFunc(text, func(id string) string {
		if names[id] == "" {
			names[id] = fmt.Sprintf(`"uuid-%d"`, len(names))
		}
		return names[id]
	})
}

// TestBoxReplay runs the reference site from frames to the CLI output.
func TestBoxReplay(t *testing.T) { replaySite(t, boxDir) }

// TestNeighborsReplay does the same with the other passive protocols.
func TestNeighborsReplay(t *testing.T) { replaySite(t, "../../testdata/voisinage") }

func replaySite(t *testing.T, site string) {
	frames := readFrames(t, filepath.Join(site, "frames.txt"))
	setClock(t, frames[0].at.Add(time.Hour))
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	configPath := filepath.Join(dir, "config.toml")
	example, err := os.ReadFile("../../examples/box-seule.toml")
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf("%s\n[storage]\nstate_dir = %q\n", example, state)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	created := 0
	replay := func(frames []sighting) {
		t.Helper()
		s, err := store.Open(t.Context(), state, clock)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.Update(t.Context(), func(tx *sql.Tx) error {
			for _, f := range frames {
				list, err := decode.Frame(f.frame, f.at, "eth0")
				if err != nil {
					return err
				}
				for _, o := range list {
					r, err := inventory.Apply(t.Context(), tx, o)
					if err != nil {
						return err
					}
					if r.Created {
						created++
					}
				}
			}
			// The site was heard throughout.
			return health.Record(t.Context(), tx, health.Snapshot{
				Service:  health.Service{StartedAt: frames[0].at, Heartbeat: frames[len(frames)-1].at},
				Listened: []health.Listened{{Segment: "eth0", Interval: inventory.Interval{Start: frames[0].at, End: frames[len(frames)-1].at}}},
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	show := func() string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run([]string{"inventory", "--json", "--config", configPath}, &stdout, &stderr); code != exitOK {
			t.Fatalf("exit code %d: %s", code, &stderr)
		}
		return stdout.String()
	}

	// The probe restarts halfway.
	replay(frames[:len(frames)/2])
	replay(frames[len(frames)/2:])
	first := show()
	golden := filepath.Join(site, "inventory.json")
	got := stableUUIDs(first)
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("inventory differs from %s, got:\n%s", golden, got)
	}

	// Replaying known frames changes nothing, UUIDs included.
	before := created
	replay(frames)
	if created != before {
		t.Errorf("%d devices created again", created-before)
	}
	if again := show(); again != first {
		t.Errorf("a second replay changed the inventory:\n%s", again)
	}
}
