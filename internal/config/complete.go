package config

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Place is what differs from one site to another in [sync].
type Place struct {
	Host     string // full name of the API
	Customer string // slug
	Site     string // slug
}

var (
	slug       = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	syncHeader = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*sync[ \t]*\][^\n]*(\n|\z)`)
)

func validSlug(v string) bool { return len(v) <= 63 && slug.MatchString(v) }

// placeSettings are in the order of the questions.
var placeSettings = []struct {
	key, question, expected string
	valid                   func(string) bool
	given                   func(Place) string
}{
	{"host", "Full name of the API", `a full name, without https:// or port, example: "ingest.example.ts.net"`, fullName, func(p Place) string { return p.Host }},
	{"customer", "Customer slug", `lowercase letters, digits and hyphens, example: "acme"`, validSlug, func(p Place) string { return p.Customer }},
	{"site", "Site slug", `lowercase letters, digits and hyphens, example: "headquarters"`, validSlug, func(p Place) string { return p.Site }},
}

// Complete adds the settings of the place that a document in sync mode lacks:
// the given ones, then the answers to ask, which may be nil. The rest of the
// document is left as it is. What is still missing is reported by Parse, like
// any other error of the document.
func Complete(data []byte, given Place, ask func(question string) (string, error)) ([]byte, error) {
	var draft struct {
		Mode string         `toml:"mode"`
		Sync map[string]any `toml:"sync"`
	}
	if toml.Unmarshal(data, &draft) != nil {
		return data, nil
	}
	if draft.Mode != ModeSync {
		if given != (Place{}) {
			return nil, errors.New(`the API, the customer and the site are only for mode = "sync"`)
		}
		return data, nil
	}
	lines := ""
	for _, s := range placeSettings {
		value := s.given(given)
		if current, ok := draft.Sync[s.key]; ok {
			if value != "" && current != any(value) {
				return nil, fmt.Errorf("sync.%s: the file already has another value", s.key)
			}
			continue
		}
		if value == "" && ask != nil {
			question := fmt.Sprintf("%s (%s): ", s.question, s.expected)
			for prefix := ""; !s.valid(value); prefix = "Not valid, expected " + s.expected + ".\n" {
				answer, err := ask(prefix + question)
				if errors.Is(err, io.EOF) {
					return data, nil
				} else if err != nil {
					return nil, err
				}
				value = strings.TrimSpace(answer)
			}
		}
		if value == "" {
			continue
		}
		if !s.valid(value) {
			return nil, fmt.Errorf("sync.%s: expected %s", s.key, s.expected)
		}
		lines += fmt.Sprintf("%s = %q\n", s.key, value) // plain ASCII, see valid
	}
	if lines == "" {
		return data, nil
	}
	text := string(data)
	if at := syncHeader.FindStringIndex(text); at != nil {
		before, after := text[:at[1]], text[at[1]:]
		if !strings.HasSuffix(before, "\n") {
			before += "\n"
		}
		return []byte(before + lines + after), nil
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return []byte(text + "\n[sync]\n" + lines), nil
}
