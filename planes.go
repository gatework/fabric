package fabric

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/gatework/netops/set"
)

// PlaneVLANs validates a connection's plane label or its explicit plane-to-VLAN
// mapping, for example "business=100;management=200-201". It returns the mapped
// VLANs in order. A plain label covers all networks and returns no extra VLANs.
// Finite trunks must account for every declared VLAN exactly once.
func (p AccessPolicy) PlaneVLANs(networks []VLAN) ([]VLAN, error) {
	if strings.IndexFunc(p.Plane, unicode.IsControl) != -1 {
		return nil, fmt.Errorf("%w: plane must be single-line text", ErrInvalid)
	}
	if !strings.Contains(p.Plane, "=") {
		if strings.ContainsAny(p.Plane, ";、,") {
			return nil, fmt.Errorf("%w: multiple planes require name=VLAN mappings", ErrInvalid)
		}
		return nil, nil
	}
	seen := map[string]bool{}
	claimed := set.New[uint16]()
	for field := range strings.SplitSeq(p.Plane, ";") {
		name, ranges, ok := strings.Cut(field, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, "、,") || seen[name] {
			return nil, fmt.Errorf("%w: invalid or duplicate plane %q", ErrInvalid, name)
		}
		ids, err := set.Parse[uint16](ranges)
		if err != nil || ids.IsEmpty() {
			return nil, fmt.Errorf("%w: plane %s requires valid VLANs", ErrInvalid, name)
		}
		for r := range ids.All() {
			if !VLAN(r.Min).Valid() || !VLAN(r.Max).Valid() {
				return nil, fmt.Errorf("%w: plane %s VLAN out of range", ErrInvalid, name)
			}
		}
		if !claimed.Intersection(ids).IsEmpty() {
			return nil, fmt.Errorf("%w: plane %s overlaps another plane", ErrInvalid, name)
		}
		claimed = claimed.Union(ids)
		seen[name] = true
	}
	var mapped []VLAN
	for r := range claimed.All() {
		for n := r.Min; n <= r.Max; n++ {
			mapped = append(mapped, VLAN(n))
		}
	}
	if !p.AllVLANs || len(networks) > 0 {
		declared := slices.Clone(networks)
		slices.Sort(declared)
		if !slices.Equal(mapped, slices.Compact(declared)) {
			return nil, fmt.Errorf("%w: plane mappings must match declared VLANs", ErrInvalid)
		}
	}
	return mapped, nil
}
