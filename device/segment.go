package device

import (
	"cmp"
	"slices"

	"github.com/gatework/fabric"
)

// Layer distinguishes bridged from routed VNIs.
type Layer uint8

// VNI layers.
const (
	LayerUnknown Layer = iota
	LayerL2
	LayerL3
)

// String returns "l2", "l3" or "unknown".
func (l Layer) String() string {
	switch l {
	case LayerL2:
		return "l2"
	case LayerL3:
		return "l3"
	case LayerUnknown:
		return "unknown"
	default:
		return "unknown"
	}
}

// Segment joins everything a switch configures for one VNI: the VLAN that
// maps to it, the VRF that claims it, its NVE membership, its EVPN
// instance and the VLAN's SVI. A complete L2 segment has a VLAN, an NVE
// member and an EVPN instance; a complete L3 segment has a VRF, a VLAN, an
// associate-vrf NVE member and an SVI in that VRF.
type Segment struct {
	VNI   fabric.VNI    `json:"vni"`
	Layer Layer         `json:"layer"`
	VLANs []fabric.VLAN `json:"vlans,omitempty"`
	// VRF names the sole routing owner. VRFs records all conflicting owners.
	VRF    string     `json:"vrf,omitempty"`
	VRFs   []string   `json:"vrfs,omitempty"`
	Member *NVEMember `json:"member,omitempty"`
	EVPN   *EVPNVNI   `json:"evpn,omitempty"`
	SVI    *Interface `json:"svi,omitempty"`
}

// VLAN returns the single VLAN mapped to the segment.
func (s Segment) VLAN() (fabric.VLAN, bool) {
	if len(s.VLANs) != 1 {
		return 0, false
	}
	return s.VLANs[0], true
}

// Gaps names the parts a segment of its layer lacks, for example
// "evpn" or "nve_member". An empty result means the segment is complete.
func (s Segment) Gaps() []string {
	var gaps []string
	if len(s.VLANs) == 0 {
		gaps = append(gaps, "vlan")
	}
	if len(s.VLANs) > 1 {
		gaps = append(gaps, "multiple_vlans")
	}
	if s.Member == nil {
		gaps = append(gaps, "nve_member")
	}
	switch s.Layer {
	case LayerL2:
		if s.EVPN == nil {
			gaps = append(gaps, "evpn")
		}
	case LayerL3:
		switch {
		case len(s.VRFs) > 1:
			gaps = append(gaps, "multiple_vrfs")
		case s.VRF == "":
			gaps = append(gaps, "vrf")
		}
		if s.SVI == nil {
			gaps = append(gaps, "svi")
		} else if !s.SVI.IPForward || s.SVI.VRF != s.VRF {
			gaps = append(gaps, "svi_vrf")
		}
		if s.Member != nil && !s.Member.AssociateVRF {
			gaps = append(gaps, "associate_vrf")
		}
	case LayerUnknown:
	}
	return gaps
}

// HasSegments reports whether any configuration references a VNI. It avoids
// assembling and sorting the complete model for a presence check.
func (c *Config) HasSegments() bool {
	if len(c.EVPN) > 0 || c.NVE != nil && len(c.NVE.Members) > 0 {
		return true
	}
	for _, vlan := range c.VLANs {
		if vlan.VNI != 0 {
			return true
		}
	}
	for _, vrf := range c.VRFs {
		if vrf.VNI != 0 {
			return true
		}
	}
	return false
}

// Segments returns every VNI referenced anywhere in the configuration,
// ordered by VNI.
func (c *Config) Segments() []Segment {
	size := len(c.EVPN)
	if c.NVE != nil {
		size = max(size, len(c.NVE.Members))
	}
	out := make([]Segment, 0, size)
	byVNI := make(map[fabric.VNI]int, size)
	// Store indexes, never pointers into a slice which can grow.
	get := func(v fabric.VNI) *Segment {
		i, ok := byVNI[v]
		if !ok {
			i = len(out)
			byVNI[v] = i
			out = append(out, Segment{VNI: v})
		}
		return &out[i]
	}
	for vlan, def := range c.VLANs {
		if def.VNI != 0 {
			s := get(def.VNI)
			s.VLANs = append(s.VLANs, vlan)
		}
	}
	for name, vrf := range c.VRFs {
		if vrf.VNI != 0 {
			s := get(vrf.VNI)
			s.VRFs = append(s.VRFs, name)
			s.Layer = LayerL3
		}
	}
	if c.NVE != nil {
		for vni, m := range c.NVE.Members {
			s := get(vni)
			s.Member = &m
			if m.AssociateVRF {
				s.Layer = LayerL3
			}
		}
	}
	for vni, e := range c.EVPN {
		s := get(vni)
		s.EVPN = &e
	}
	for i := range out {
		c.completeSegment(&out[i])
	}
	slices.SortFunc(out, func(a, b Segment) int { return cmp.Compare(a.VNI, b.VNI) })
	return out
}

func (c *Config) completeSegment(s *Segment) {
	slices.Sort(s.VLANs)
	if len(s.VRFs) == 1 {
		s.VRF, s.VRFs = s.VRFs[0], nil
	} else {
		slices.Sort(s.VRFs)
	}
	if s.Layer == LayerUnknown && (s.EVPN != nil || s.Member != nil) {
		s.Layer = LayerL2
	}
	if v, ok := s.VLAN(); ok {
		if svi, ok := c.Interfaces[v.SVI()]; ok {
			s.SVI = &svi
		}
	}
	if s.Layer == LayerUnknown && len(s.VLANs) > 0 {
		s.Layer = LayerL2
	}
}

// L3VNIs returns the VNIs claimed by VRFs. Multiple owners have an empty name.
func (c *Config) L3VNIs() map[fabric.VNI]string {
	out := map[fabric.VNI]string{}
	for name, v := range c.VRFs {
		if v.VNI != 0 {
			if _, seen := out[v.VNI]; seen {
				out[v.VNI] = ""
			} else {
				out[v.VNI] = name
			}
		}
	}
	return out
}

// RoutedVLANs identifies L3 transit VLANs from their routing owner and SVI.
// A competing EVPN instance or an explicitly bridged NVE member must remain
// visible as a conflict, not be hidden as a routing transit.
func (c *Config) RoutedVLANs() map[fabric.VLAN]string {
	out := make(map[fabric.VLAN]string)
	for _, s := range c.Segments() {
		vlan, unique := s.VLAN()
		if !unique || s.Layer != LayerL3 || s.VRF == "" || s.SVI == nil || !s.SVI.IPForward || s.SVI.VRF != s.VRF {
			continue
		}
		if s.EVPN == nil && (s.Member == nil || s.Member.AssociateVRF) {
			out[vlan] = s.VRF
		}
	}
	return out
}
