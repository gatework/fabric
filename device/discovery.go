package device

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
)

// Discovery describes the selected table and ports with contradictory advertisements.
type Discovery struct {
	Source    evidence.Dimension `json:"source,omitempty"`
	Conflicts []string           `json:"conflicts,omitempty"`
}

// NeighborSource selects a complete table, including a complete empty table.
func (s *Switch) NeighborSource() evidence.Dimension {
	switch {
	case s.Has(DimLLDP):
		return DimLLDP
	case s.Has(DimCDP):
		return DimCDP
	default:
		return ""
	}
}

// Discovery compares positive observations. Absence in one protocol alone
// cannot refute a peer reported by the other.
func (s *Switch) Discovery() Discovery {
	d := Discovery{Source: s.NeighborSource()}
	type endpoint struct{ name, port string }
	seen := map[string]endpoint{}
	add := func(local, name, remote string) {
		local, _ = CanonicalInterface(local)
		remote, _ = CanonicalInterface(remote)
		name, _, _ = strings.Cut(strings.TrimSpace(name), "(")
		name, _, _ = strings.Cut(name, ".")
		name = strings.ToLower(name)
		prev := seen[local]
		if prev.name != "" && name != "" && prev.name != name || prev.port != "" && remote != "" && !strings.EqualFold(prev.port, remote) {
			d.Conflicts = append(d.Conflicts, local)
		}
		seen[local] = endpoint{cmp.Or(prev.name, name), cmp.Or(prev.port, remote)}
	}
	if s.Has(DimLLDP) {
		for _, n := range s.State.LLDP {
			add(n.LocalPort, n.SystemName, n.RemotePort)
		}
	}
	if s.Has(DimCDP) {
		for _, n := range s.State.Neighbors {
			add(n.LocalPort, cmp.Or(n.SystemName, n.DeviceID), n.RemotePort)
		}
	}
	slices.Sort(d.Conflicts)
	d.Conflicts = slices.Compact(d.Conflicts)
	return d
}

// Conflicted reports whether a canonical local interface has inconsistent identities.
func (d Discovery) Conflicted(port string) bool {
	_, ok := slices.BinarySearch(d.Conflicts, port)
	return ok
}
