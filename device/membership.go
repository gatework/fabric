package device

import (
	"github.com/gatework/fabric"
)

// Memberships indexes a single operational table. A complete table can
// establish absence. A partial or missing table never establishes health.
type Memberships struct {
	complete bool
	rows     map[fabric.VNI][]NVEVNI
	vlans    map[fabric.VLAN][]fabric.VNI
}

// Memberships preserves competing claims on both sides of a VLAN/VNI mapping.
func (s *Switch) Memberships() Memberships {
	m := Memberships{complete: s.Has(DimNVEVNIs), rows: make(map[fabric.VNI][]NVEVNI), vlans: make(map[fabric.VLAN][]fabric.VNI)}
	for _, v := range s.State.NVEVNIs {
		m.rows[v.VNI] = append(m.rows[v.VNI], v)
		if vlan, err := fabric.ParseVLAN(v.Domain); v.Layer == "L2" && err == nil {
			m.vlans[vlan] = append(m.vlans[vlan], v.VNI)
		}
	}
	return m
}

// Binding describes whether one expected forwarding identity was observed.
type Binding string

// Membership binding states retain a distinction between evidence gaps and
// confirmed mismatches. Bound does not imply that the VNI is up.
const (
	BindingUnknown  Binding = "unknown"
	BindingAbsent   Binding = "absent"
	BindingConflict Binding = "conflict"
	BindingMatched  Binding = "matched"
)

// Lookup checks both directions for a bridged domain. For a routed domain
// pass a zero VLAN and the name of the routing owner.
func (m Memberships) Lookup(vni fabric.VNI, vlan fabric.VLAN, vrf string) (NVEVNI, Binding) {
	if !m.complete || !vni.Valid() {
		return NVEVNI{}, BindingUnknown
	}
	rows := m.rows[vni]
	if vlan.Valid() {
		claims := m.vlans[vlan]
		if len(claims) == 1 && claims[0] != vni && len(m.rows[claims[0]]) == 1 {
			return m.rows[claims[0]][0], BindingConflict
		}
		if len(claims) > 1 || len(claims) == 1 && claims[0] != vni {
			return NVEVNI{}, BindingConflict
		}
	}
	if len(rows) == 0 {
		return NVEVNI{}, BindingAbsent
	}
	if len(rows) > 1 {
		return NVEVNI{}, BindingConflict
	}
	row := rows[0]
	if !vlan.Valid() && vrf == "" || row.Domain == "" || row.Layer != "L2" && row.Layer != "L3" {
		return row, BindingUnknown
	}
	if vlan.Valid() {
		actual, err := fabric.ParseVLAN(row.Domain)
		if row.Layer == "L2" && err == nil && actual == vlan {
			return row, BindingMatched
		}
	} else if row.Layer == "L3" && row.Domain == vrf {
		return row, BindingMatched
	}
	return row, BindingConflict
}
