package config

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Request tells where to find the settings that differ between sites.
type Request struct {
	Given  map[string]string // from the command line, by key such as "sync.site"; lists are separated by commas
	Detect Detector
	Ask    func(question string) (string, error) // nil: nobody to answer
}

// Detector proposes values read on this machine, none if it has a doubt.
type Detector struct {
	Interface func() string
	Segments  func(interfaces []string) []string
}

// Setting is a value of the completed document and its origin.
type Setting struct{ Key, Value, Source string }

// Origins of a setting.
const (
	fromOption   = "command line"
	fromFile     = "file"
	fromAnswer   = "answer"
	fromDefault  = "default"
	fromDetector = "detected"
)

var slug = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func validSlug(v string) bool { return len(v) <= 63 && slug.MatchString(v) }

// siteSetting is a setting that the command line can give.
type siteSetting struct {
	key, question, expected string
	parse                   func(string) (any, bool) // string, int64 or []any, as TOML decodes them
	optional                bool                     // Parse has a default
	silent                  bool                     // never asked
	origin                  string                   // of the proposed value
	propose                 func(d Detector, interfaces []string) string
	correct                 func(string) string // proposes a valid value instead of a wrong answer
}

func text(valid func(string) bool) func(string) (any, bool) {
	return func(v string) (any, bool) { return v, valid(v) }
}

func list(valid func(string) bool) func(string) (any, bool) {
	return func(v string) (any, bool) {
		values := []any{}
		for _, item := range splitList(v) {
			if !valid(item) || slices.Contains(values, any(item)) {
				return nil, false
			}
			values = append(values, item)
		}
		return values, true
	}
}

func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

func fixed(v string) func(Detector, []string) string {
	return func(Detector, []string) string { return v }
}

// siteSettings are in the order of the questions.
var siteSettings = []siteSetting{
	{key: "mode", question: "Mode, sync (send the results to the API) or local (send nothing)", expected: `"sync" to send the results to the API, or "local"`,
		parse:  text(func(v string) bool { return v == ModeLocal || v == ModeSync }),
		origin: fromDefault, propose: fixed(ModeSync)},
	{key: "sync.host", question: "Full name of the API", expected: `a full name, without https:// or port, example: "ingest.example.ts.net"`,
		parse: text(fullName)},
	{key: "sync.customer", question: "Customer slug", expected: `lowercase letters, digits and hyphens, example: "acme"`,
		parse: text(validSlug), correct: slugify},
	{key: "sync.site", question: "Site slug", expected: `lowercase letters, digits and hyphens, example: "headquarters"`,
		parse: text(validSlug), correct: slugify},
	{key: "inventory.interfaces", question: "Network interface", expected: `names separated by commas, example: "eth0"`,
		parse: func(v string) (any, bool) {
			values, ok := list(func(v string) bool { return checkInterface(v) == nil })(v)
			return values, ok && len(values.([]any)) > 0
		},
		origin: fromDetector,
		propose: func(d Detector, _ []string) string {
			if d.Interface == nil {
				return ""
			}
			return d.Interface()
		}},
	{key: "inventory.segments", question: "Network to inventory", expected: `private networks separated by commas, example: "192.168.1.0/24"`,
		parse: func(v string) (any, bool) {
			values, ok := list(func(v string) bool {
				var p Prefix
				return p.UnmarshalText([]byte(v)) == nil && checkSegment(p.Prefix) == nil
			})(v)
			return values, ok && len(values.([]any)) > 0
		},
		origin: fromDetector,
		propose: func(d Detector, interfaces []string) string {
			if d.Segments == nil {
				return ""
			}
			return strings.Join(d.Segments(interfaces), ", ")
		},
		correct: func(v string) string { // the address of a machine instead of the network
			var fixed []string
			for _, item := range splitList(v) {
				var p Prefix
				if p.UnmarshalText([]byte(item)) != nil {
					before, bits, _ := strings.Cut(item, "/")
					var a Address
					n, err := strconv.Atoi(bits)
					if err != nil || a.UnmarshalText([]byte(before)) != nil {
						return ""
					}
					if p.Prefix, err = a.Prefix(n); err != nil {
						return ""
					}
				}
				fixed = append(fixed, p.String())
			}
			return strings.Join(fixed, ", ")
		}},
	{key: "inventory.exclusions", question: "Addresses never to query", expected: `addresses or networks separated by commas, or "none"`,
		parse: func(v string) (any, bool) {
			if v == "none" {
				v = ""
			}
			return list(func(v string) bool { var t Target; return t.UnmarshalText([]byte(v)) == nil })(v)
		},
		optional: true, origin: fromDefault, propose: fixed("none")},
	{key: "storage.max_megabytes", expected: fmt.Sprintf("a number from %d to %d", minMegabytes, maxMegabytes),
		parse: func(v string) (any, bool) {
			n, err := strconv.ParseInt(v, 10, 64)
			return n, err == nil && n >= minMegabytes && n <= maxMegabytes
		},
		optional: true, silent: true, origin: fromDefault, propose: fixed(strconv.Itoa(defaultMegabytes))},
}

var accents = strings.NewReplacer("à", "a", "â", "a", "ä", "a", "ç", "c", "é", "e", "è", "e", "ê", "e", "ë", "e",
	"î", "i", "ï", "i", "ô", "o", "ö", "o", "ù", "u", "û", "u", "ü", "u", "œ", "oe")

func slugify(v string) string {
	words := strings.FieldsFunc(accents.Replace(strings.ToLower(v)), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })
	return strings.Join(words, "-")
}

func display(v any) string {
	values, ok := v.([]any)
	if !ok {
		return fmt.Sprint(v)
	}
	if len(values) == 0 {
		return "none"
	}
	var items []string
	for _, item := range values {
		items = append(items, fmt.Sprint(item))
	}
	return strings.Join(items, ", ")
}

// Complete adds to a document, possibly empty, the settings that differ
// between sites. Each one comes from the command line, or else from the
// document, or else from an answer or a default. The document is only
// rewritten, without its comments, if a value is replaced. What is still
// missing is reported by Parse, like any other error of the document.
func Complete(data []byte, r Request) ([]byte, []Setting, error) {
	content := map[string]any{}
	if toml.Unmarshal(data, &content) != nil {
		return data, nil, nil
	}
	var settings []Setting
	added, replaced := map[string][]string{}, false
	mode, interfaces := any(nil), []string(nil)
	for _, s := range siteSettings {
		section, name, nested := strings.Cut(s.key, ".")
		if !nested {
			section, name = "", s.key
		}
		if section == "sync" && mode != any(ModeSync) {
			if r.Given[s.key] != "" {
				return nil, nil, errors.New(`the API, the customer and the site are only for mode = "sync"`)
			}
			continue
		}
		table := content
		if nested {
			switch t := content[section].(type) {
			case map[string]any:
				table = t
			case nil:
				table = map[string]any{} // attached below, if it receives a value
			default:
				return data, nil, nil // refused by Parse
			}
		}
		current, exists := table[name]
		value, source := current, fromFile
		var err error
		if given := r.Given[s.key]; given != "" {
			parsed, ok := s.parse(given)
			if !ok {
				return nil, nil, fmt.Errorf("%s: expected %s%s", s.key, s.expected, s.hint(given))
			}
			if !exists || !reflect.DeepEqual(parsed, current) {
				value, source = parsed, fromOption
			}
		} else if !exists {
			if value, source, err = s.find(r, interfaces); err != nil {
				return nil, nil, err
			}
		}
		if value == nil {
			continue
		}
		settings = append(settings, Setting{s.key, display(value), source})
		switch s.key {
		case "mode":
			mode = value
			if _, ok := content["sync"]; ok && value == any(ModeLocal) && source == fromOption {
				delete(content, "sync") // this mode refuses it
				replaced = true
			}
		case "inventory.interfaces":
			interfaces = splitList(display(value))
		}
		if source == fromFile || s.optional && source == fromDefault && (r.Ask == nil || s.silent) {
			continue
		}
		table[name] = value
		if nested {
			content[section] = table
		}
		replaced = replaced || exists
		added[section] = append(added[section], name+" = "+literal(value)+"\n")
	}
	if len(added) == 0 && !replaced {
		return data, settings, nil
	}
	if !replaced {
		// Not every way of writing a section is recognized: the result decides.
		result, check := insert(string(data), added), map[string]any{}
		if toml.Unmarshal(result, &check) == nil && reflect.DeepEqual(check, content) {
			return result, settings, nil
		}
	}
	result, err := toml.Marshal(content)
	return result, settings, err
}

// hint helps with a wrong option, which is never corrected silently.
func (s siteSetting) hint(wrong string) string {
	if s.correct != nil {
		if v := s.correct(wrong); v != "" {
			if _, ok := s.parse(v); ok {
				return fmt.Sprintf(". Did you mean %q?", v)
			}
		}
	}
	return ""
}

// find asks for a missing setting, or takes the proposed value if there is
// nobody to answer. It returns nil if there is no value.
func (s siteSetting) find(r Request, interfaces []string) (value any, source string, err error) {
	proposed, origin := "", s.origin
	if s.propose != nil {
		proposed = s.propose(r.Detect, interfaces)
	}
	for prefix := ""; r.Ask != nil && !s.silent; {
		question := fmt.Sprintf("%s%s (%s): ", prefix, s.question, s.expected)
		if proposed != "" {
			question = fmt.Sprintf("%s%s [%s]: ", prefix, s.question, proposed)
		}
		answer, err := r.Ask(question)
		if errors.Is(err, io.EOF) { // not an agreement with the proposed value
			return nil, "", fmt.Errorf("%s: no answer", s.key)
		} else if err != nil {
			return nil, "", err
		}
		answer = strings.TrimSpace(answer)
		if answer == "" {
			if proposed != "" {
				break
			}
			prefix = "A value is required.\n"
			continue
		}
		if value, ok := s.parse(answer); ok {
			return value, fromAnswer, nil
		}
		prefix = "Not valid, expected " + s.expected + ".\n"
		if s.correct != nil {
			if v := s.correct(answer); v != "" {
				if _, ok := s.parse(v); ok {
					proposed, origin = v, fromAnswer
				}
			}
		}
	}
	value, ok := s.parse(proposed)
	if proposed == "" || !ok {
		return nil, "", nil
	}
	return value, origin, nil
}

// literal writes a value whose characters were checked: plain ASCII, without
// quotes or escapes.
func literal(v any) string {
	switch v := v.(type) {
	case []any:
		var items []string
		for _, item := range v {
			items = append(items, literal(item))
		}
		return "[" + strings.Join(items, ", ") + "]"
	case string:
		return strconv.Quote(v)
	}
	return fmt.Sprint(v)
}

// insert adds lines at the start of the sections and keeps all the rest.
func insert(document string, added map[string][]string) []byte {
	if document != "" && !strings.HasSuffix(document, "\n") {
		document += "\n"
	}
	for _, section := range slices.Sorted(maps.Keys(added)) {
		lines := strings.Join(added[section], "")
		if section == "" {
			continue // last, to stay at the top
		}
		header := regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*` + section + `[ \t]*\][^\n]*\n`)
		if at := header.FindStringIndex(document); at != nil {
			document = document[:at[1]] + lines + document[at[1]:]
		} else {
			document += "\n[" + section + "]\n" + lines
		}
	}
	return []byte(strings.Join(added[""], "") + document)
}

// ValidSegment reports whether a network may be inventoried.
func ValidSegment(p Prefix) bool { return checkSegment(p.Prefix) == nil }
