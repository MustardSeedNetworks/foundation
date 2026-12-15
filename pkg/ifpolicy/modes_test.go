// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package ifpolicy_test

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/MustardSeedNetworks/foundation/pkg/ifpolicy"
)

// mode is a test codec with niac-go's grammar, so its file and helper cases
// run here unchanged: NAME=direct, NAME=access:VLAN or NAME=trunk:VLAN,...
// Direct owns the whole interface; access moves; a trunk widens.
type mode struct {
	Iface string
	Kind  string
	VLANs []int
}

type modes struct{}

var _ ifpolicy.Codec[mode] = modes{}

func (modes) Parse(text string) (mode, error) {
	name, value, ok := strings.Cut(text, "=")
	if !ok || name == "" || strings.TrimSpace(name) != name {
		return mode{}, fmt.Errorf("invalid policy %q", text)
	}
	kind, list, _ := strings.Cut(value, ":")
	entry := mode{Iface: name, Kind: kind}
	switch {
	case kind == "direct" && list == "" && !strings.Contains(value, ":"):
		return entry, nil
	case kind == "access" || kind == "trunk":
	default:
		return mode{}, fmt.Errorf("invalid policy %q", text)
	}
	for item := range strings.SplitSeq(list, ",") {
		vlan, err := strconv.Atoi(item)
		if err != nil || vlan < 1 || vlan > 4094 || strconv.Itoa(vlan) != item {
			return mode{}, fmt.Errorf("invalid policy %q: VLAN must be between 1 and 4094", text)
		}
		entry.VLANs = append(entry.VLANs, vlan)
	}
	if kind == "access" && len(entry.VLANs) != 1 || !slices.IsSorted(entry.VLANs) {
		return mode{}, fmt.Errorf("invalid policy %q", text)
	}
	return entry, nil
}

func (modes) Format(entry mode) string {
	if entry.Kind == "direct" {
		return entry.Iface + "=direct"
	}
	vlans := make([]string, len(entry.VLANs))
	for i, vlan := range entry.VLANs {
		vlans[i] = strconv.Itoa(vlan)
	}
	return entry.Iface + "=" + entry.Kind + ":" + strings.Join(vlans, ",")
}

func (modes) Interface(entry mode) string { return entry.Iface }

func (modes) Validate(entries []mode) error {
	seen := map[string][]string{}
	for _, entry := range entries {
		kinds := seen[entry.Iface]
		switch {
		case slices.Contains(kinds, entry.Kind):
			return errors.New("duplicate " + entry.Kind + " policy for " + entry.Iface)
		case len(kinds) > 0 && (entry.Kind == "direct" || slices.Contains(kinds, "direct")):
			return errors.New("interface " + entry.Iface + " cannot combine direct with another mode")
		}
		seen[entry.Iface] = append(kinds, entry.Kind)
	}
	return nil
}

func (c modes) Transition(existing []mode, entry mode) ifpolicy.Approval[mode] {
	approval := ifpolicy.Approval[mode]{Result: entry}
	for _, current := range existing {
		switch {
		case current.Iface != entry.Iface, c.Format(current) == c.Format(approval.Result):
		case current.Kind == "direct" || entry.Kind == "direct":
			approval.Replaced = append(approval.Replaced, current)
		case current.Kind == "trunk" && entry.Kind == "trunk":
			union := slices.Concat(current.VLANs, approval.Result.VLANs)
			slices.Sort(union)
			approval.Result.VLANs = slices.Compact(union)
			if c.Format(approval.Result) != c.Format(current) {
				approval.Replaced = append(approval.Replaced, current)
			}
		case current.Kind == entry.Kind:
			approval.Replaced = append(approval.Replaced, current)
		}
	}
	return approval
}

func must(text string) mode {
	entry, err := modes{}.Parse(text)
	if err != nil {
		panic(err)
	}
	return entry
}
