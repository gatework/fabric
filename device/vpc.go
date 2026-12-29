package device

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/netops/v2/set"
)

// VPCHealth distinguishes a confirmed fault from missing proof.
type VPCHealth uint8

// VPC health verdicts, with uncertainty as the zero value.
const (
	VPCUnknown VPCHealth = iota
	VPCFailed
	VPCReady
)

// DomainHealth combines adjacency, each consistency check and the configured
// synchronization path. A confirmed fault takes priority over a missing row.
func (v *VPCStatus) DomainHealth(cfg *Config) VPCHealth {
	if v == nil || v.DomainID <= 0 {
		return VPCUnknown
	}
	if !v.ReadyForAccess(v.DomainID) {
		return VPCFailed
	}
	return v.PeerLinkHealth(cfg)
}

// PeerLinkReady requires positive evidence before admitting a change.
func (v *VPCStatus) PeerLinkReady(cfg *Config) bool {
	return v.PeerLinkHealth(cfg) == VPCReady
}

// ReadyForChange also requires local forwarding on every declared member.
// Peer forwarding can mask the loss of redundancy during a change.
func (v *VPCStatus) ReadyForChange(cfg *Config) bool {
	if v.DomainHealth(cfg) != VPCReady || v.MemberBindingHealth(cfg) != VPCReady {
		return false
	}
	for _, m := range v.Members {
		if !m.Forwarding() {
			return false
		}
	}
	return true
}

// MemberBindingHealth checks the configured ID-to-port bijection independently
// of forwarding. A missing runtime row says nothing about local forwarding.
// Both tables may be empty on a domain with no server attachments.
func (v *VPCStatus) MemberBindingHealth(cfg *Config) VPCHealth {
	if v == nil || v.DomainID <= 0 || cfg == nil || cfg.VPC == nil {
		return VPCUnknown
	}
	if v.DomainID != cfg.VPC.ID {
		return VPCFailed
	}
	members := make(map[int]int, len(v.Members))
	ports := make(map[int]bool, len(v.Members))
	for name, intf := range cfg.Interfaces {
		if intf.VPC == 0 {
			continue
		}
		port := bundleNumber(name)
		if port == 0 || intf.VPC < 0 || intf.Admin == AdminDown || intf.PeerLink || intf.ChannelGroup != 0 ||
			members[intf.VPC] != 0 || ports[port] {
			return VPCFailed
		}
		members[intf.VPC] = port
		ports[port] = true
	}
	for _, m := range v.Members {
		port := bundleNumber(m.Port)
		if port == 0 || members[m.ID] != port {
			return VPCFailed
		}
		// A second row cannot consume the same binding.
		delete(members, m.ID)
	}
	if len(members) > 0 {
		return VPCUnknown
	}
	return VPCReady
}

func bundleNumber(name string) int {
	port, kind := CanonicalInterface(name)
	if kind != KindPortChannel {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimPrefix(port, "port-channel"))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// PeerLinkHealth verifies the synchronization path. A virtual peer-link may
// have a logical port-channel, but it must never claim physical members.
func (v *VPCStatus) PeerLinkHealth(cfg *Config) VPCHealth {
	if cfg == nil || cfg.VPC == nil || v == nil || v.DomainID <= 0 {
		return VPCUnknown
	}
	d := cfg.VPC
	virtual := d.VirtualPeerLink != ""
	if v.DomainID != d.ID || virtual != v.VirtualPeerLink {
		return VPCFailed
	}
	var want string
	for name, i := range cfg.Interfaces {
		if !i.PeerLink {
			continue
		}
		port, kind := CanonicalInterface(name)
		if kind != KindPortChannel || want != "" || i.Admin == AdminDown || i.VPC != 0 || i.ChannelGroup != 0 {
			return VPCFailed
		}
		want = port
	}
	if len(v.PeerLinks) == 0 {
		if virtual && want == "" {
			return VPCReady
		}
		return VPCUnknown
	}
	if len(v.PeerLinks) != 1 || !v.PeerLinks[0].Up {
		return VPCFailed
	}
	group := bundleNumber(v.PeerLinks[0].Port)
	if group == 0 {
		return VPCUnknown
	}
	if want != "" && group != bundleNumber(want) {
		return VPCFailed
	}
	if !virtual {
		if want == "" {
			return VPCUnknown
		}
		return VPCReady
	}
	return virtualLinkHealth(cfg, group, want != "")
}

func virtualLinkHealth(cfg *Config, group int, logical bool) VPCHealth {
	for _, i := range cfg.Interfaces {
		if i.ChannelGroup == group {
			return VPCFailed
		}
	}
	if !logical {
		return VPCReady
	}
	src, srcErr := netip.ParseAddr(cfg.VPC.VirtualPeerLinkSource)
	dst, dstErr := netip.ParseAddr(cfg.VPC.VirtualPeerLink)
	if srcErr != nil || dstErr != nil || !src.Is4() || !dst.Is4() {
		return VPCUnknown
	}
	if src == dst || !src.IsGlobalUnicast() || !dst.IsGlobalUnicast() {
		return VPCFailed
	}
	return VPCReady
}

// Degraded reports local loss of redundancy with forwarding via the peer.
// An explicit consistency failure is a fault even when peer forwarding is reported.
func (m VPCMember) Degraded() bool {
	return m.ViaPeer && !m.Up && (m.Consistent || m.ConsistencyNA)
}

// Forwarding requires a usable local leg and a successful consistency check.
func (m VPCMember) Forwarding() bool {
	return m.Up && !m.ViaPeer && m.Consistent && !m.ConsistencyNA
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
	switch v.PeerLinkHealth(s.Config) {
	case VPCUnknown:
		return "", false
	case VPCFailed:
		return "", true
	case VPCReady:
		// Continue with the VLAN and local member checks.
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
	if row == nil || !row.Forwarding() {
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
