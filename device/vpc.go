package device

import (
	"github.com/gatework/fabric"
	"github.com/gatework/netops/v2/set"
)

// PeerLinkReady checks the actual synchronization path, separately from
// domain consistency. A physical peer-link must be the single configured
// port-channel and the single live row. Virtual domains may omit that row.
func (v *VPCStatus) PeerLinkReady(cfg *Config) bool {
	if cfg == nil || cfg.VPC == nil || v == nil || v.DomainID != cfg.VPC.ID || v.DomainID <= 0 {
		return false
	}
	var want string
	for name, i := range cfg.Interfaces {
		if !i.PeerLink {
			continue
		}
		port, kind := CanonicalInterface(name)
		if kind != KindPortChannel || want != "" || i.Admin == AdminDown {
			return false
		}
		want = port
	}
	if cfg.VPC.VirtualPeerLink != "" {
		return want == "" && v.VirtualPeerLink && (len(v.PeerLinks) == 0 || len(v.PeerLinks) == 1 && v.PeerLinks[0].Up)
	}
	if v.VirtualPeerLink || want == "" || len(v.PeerLinks) != 1 || !v.PeerLinks[0].Up {
		return false
	}
	got, _ := CanonicalInterface(v.PeerLinks[0].Port)
	return got == want
}

// ActiveVLANs validates a reported active VLAN range list. Missing or
// malformed evidence does not establish either presence or absence.
func ActiveVLANs(raw string) (set.Set[uint16], bool) {
	ids, err := set.Parse[uint16](raw)
	lo, _ := ids.Min()
	hi, _ := ids.Max()
	return ids, err == nil && fabric.VLAN(lo).Valid() && fabric.VLAN(hi).Valid()
}

// ActiveVPCPort returns the unique forwarding port of a vPC on one VLAN.
// An empty port with known=true means a confirmed down or conflicting leg.
func (s *Switch) ActiveVPCPort(domain, id int, vlan fabric.VLAN) (port string, known bool) {
	if s == nil || !s.Configured() || !s.Has(DimVPC) || !s.Has(DimPortChannels) || s.State.VPC == nil || !vlan.Valid() {
		return "", false
	}
	v := s.State.VPC
	if s.Config.VPC == nil || s.Config.VPC.ID != domain || !v.ReadyForAccess(domain) || id <= 0 || !s.Config.HostVLAN(vlan) {
		return "", true
	}
	if s.Config.PeerLink() == PeerLinkPhysical && len(v.PeerLinks) == 0 {
		return "", false
	}
	if !v.PeerLinkReady(s.Config) {
		return "", true
	}
	if !v.VirtualPeerLink {
		ids, ok := ActiveVLANs(v.PeerLinks[0].VLANs)
		if !ok {
			return "", false
		}
		if !ids.Contains(uint16(vlan)) {
			return "", true
		}
	}
	var row *VPCMember
	for i := range v.Members {
		if v.Members[i].ID == id {
			if row != nil {
				return "", true
			}
			row = &v.Members[i]
		}
	}
	if row == nil || !row.Up || !row.Consistent {
		return "", true
	}
	port, kind := CanonicalInterface(row.Port)
	intf := s.Config.Interfaces[port]
	if kind != KindPortChannel || intf.VPC != id || intf.Admin == AdminDown || !intf.Carries(vlan) {
		return "", true
	}
	bundle, members, conflict := ActiveBundle(port, s.State.PortChannels)
	if conflict || bundle != port || len(members) == 0 {
		return "", true
	}
	ids, ok := ActiveVLANs(row.VLANs)
	if !ok {
		return "", false
	}
	if !ids.Contains(uint16(vlan)) {
		return "", true
	}
	return port, true
}
