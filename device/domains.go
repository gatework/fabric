package device

import (
	"slices"

	"github.com/gatework/fabric"
)

// BridgeDomain describes reconciled configuration and runtime evidence.
type BridgeDomain struct {
	VNI      fabric.VNI
	VRF      string
	Conflict bool
}

// ActiveBundle resolves a port using only active, bundled member rows.
// Two competing bundle claims are never resolved by input order.
func ActiveBundle(port string, bundles []PortChannel) (name string, members []string, conflict bool) {
	for _, b := range bundles {
		if !b.Up {
			continue
		}
		bundle, kind := CanonicalInterface(b.Name)
		if kind != KindPortChannel {
			continue
		}
		var active []string
		for _, m := range b.Members {
			if m.Bundled {
				p, k := CanonicalInterface(m.Port)
				if k == KindEthernet {
					active = append(active, p)
				}
			}
		}
		if bundle != port && !slices.Contains(active, port) {
			continue
		}
		if name != "" {
			return "", nil, true
		}
		slices.SortFunc(active, ComparePorts)
		name, members = bundle, slices.Compact(active)
	}
	return name, members, false
}
