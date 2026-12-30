package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
)

type tally map[string]int

func (t tally) print(title string) {
	fmt.Printf("%s:\n", title)
	if len(t) == 0 {
		fmt.Println("  none")
	}
	keys := slices.SortedFunc(maps.Keys(t), func(a, b string) int { return cmp.Or(cmp.Compare(t[b], t[a]), cmp.Compare(a, b)) })
	for _, k := range keys {
		fmt.Printf("  %4d  %s\n", t[k], k)
	}
}

var macPattern = regexp.MustCompile(`(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}`)

// summarize prints counts only. Host names, addresses and service instances
// stay in the private inventory; what remains describes kinds of products.
func summarize(inventoryPath, neighborsPath string) error {
	data, err := os.ReadFile(inventoryPath)
	if err != nil {
		return err
	}
	var document struct {
		Devices []struct {
			Type, State string
			Interfaces  []struct {
				MAC     string
				Private bool
			}
			Addresses  []struct{ Conflict, Reassigned bool }
			Attributes map[string]struct {
				Value, Rule, Confidence string
				Conflicts               []any
			}
			Roles    []struct{ Value string }
			Services []struct {
				Type       string
				Properties map[string]string
			}
		}
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return err
	}
	neighbors, err := os.ReadFile(neighborsPath)
	if err != nil {
		return err
	}

	types, states, systems, rules, roles, services, classes, parameters, conflicts, unexplained :=
		tally{}, tally{}, tally{}, tally{}, tally{}, tally{}, tally{}, tally{}, tally{}, tally{}
	seen := make(map[string]bool)
	named, private, withIP, disputed := 0, 0, 0, 0
	for _, d := range document.Devices {
		types[d.Type]++
		states[d.State]++
		for _, i := range d.Interfaces {
			seen[strings.ToLower(i.MAC)] = d.State != "external"
			if i.Private {
				private++
			}
		}
		if len(d.Addresses) > 0 {
			withIP++
		}
		for _, a := range d.Addresses {
			if a.Conflict || a.Reassigned {
				disputed++
			}
		}
		for name, a := range d.Attributes {
			switch name {
			case "name":
				named++
			case "os":
				systems[a.Value]++
			case "type":
				rules[a.Rule+" ("+a.Confidence+")"]++
			case "dhcp_vendor_class":
				classes[macPattern.ReplaceAllString(a.Value, "<mac>")]++
			case "dhcp_parameters":
				parameters[a.Value]++
			}
			if len(a.Conflicts) > 0 {
				conflicts[name]++
			}
		}
		for _, r := range d.Roles {
			roles[r.Value]++
		}
		once := make(map[string]bool)
		for _, s := range d.Services {
			if !once[s.Type] {
				once[s.Type] = true
				services[s.Type]++
				if d.Type == "unknown" {
					unexplained[s.Type]++
				}
			}
		}
	}

	common, onlyNeighbor := 0, 0
	counted := make(map[string]bool)
	for _, mac := range macPattern.FindAllString(string(neighbors), -1) {
		mac = strings.ToLower(mac)
		if counted[mac] {
			continue
		}
		counted[mac] = true
		if seen[mac] {
			common++
		} else {
			onlyNeighbor++
		}
	}

	fmt.Printf("Devices: %d, of which %d named and %d with an observed IP\n", len(document.Devices), named, withIP)
	fmt.Printf("Cards with a private MAC: %d. Addresses in conflict or reassigned: %d\n", private, disputed)
	fmt.Printf("Neighbor table of the server: %d MACs, of which %d seen by the probe and %d not seen\n", len(counted), common, onlyNeighbor)
	types.print("Types")
	rules.print("Rules that gave a type")
	states.print("States")
	systems.print("Systems")
	roles.print("Roles")
	conflicts.print("Attributes with contradictory values")
	services.print("Announced services, in devices")
	unexplained.print("Services of the devices of unknown type")
	classes.print("DHCP classes")
	parameters.print("Requested DHCP options")
	return nil
}
