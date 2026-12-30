package device

import (
	"net/netip"
	"slices"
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
	virtual := d.VirtualPeerLink != "" || d.VirtualPeerLinkSource != ""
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
	// A pure virtual link has no required port row, but the configured
	// endpoints must still establish a usable, non-looping path.
	health := VPCReady
	if virtual {
		health = virtualEndpoints(d)
		if health == VPCFailed {
			return health
		}
	}
	if len(v.PeerLinks) == 0 {
		if want != "" && v.peerLinkConflict(cfg, bundleNumber(want), virtual) {
			return VPCFailed
		}
		if virtual && want == "" {
			return health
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
	if want != "" && group != bundleNumber(want) || v.peerLinkConflict(cfg, group, virtual) {
		return VPCFailed
	}
	if !virtual {
		if want == "" {
			return VPCUnknown
		}
		return VPCReady
	}
	return health
}

// A runtime-only virtual link is permitted, but cannot consume a server
// bundle. Check both tables even when one is missing the other end.
func (v *VPCStatus) peerLinkConflict(cfg *Config, group int, virtual bool) bool {
	for name, port := range cfg.Interfaces {
		if virtual && port.ChannelGroup == group {
			return true
		}
		if (port.VPC != 0 || port.Admin == AdminDown) && bundleNumber(name) == group {
			return true
		}
	}
	for _, member := range v.Members {
		if bundleNumber(member.Port) == group {
			return true
		}
	}
	return false
}

func virtualEndpoints(d *VPCDomain) VPCHealth {
	src, srcErr := netip.ParseAddr(d.VirtualPeerLinkSource)
	dst, dstErr := netip.ParseAddr(d.VirtualPeerLink)
	if src.Is4() && !src.IsGlobalUnicast() || dst.Is4() && !dst.IsGlobalUnicast() {
		return VPCFailed
	}
	if srcErr != nil || dstErr != nil || !src.Is4() || !dst.Is4() {
		return VPCUnknown
	}
	if src == dst {
		return VPCFailed
	}
	return VPCReady
}

// PairHealth checks the declared synchronization path across two peers.
// Each leg still needs its own live domain and forwarding evidence.
func (d *VPCDomain) PairHealth(peer *VPCDomain) VPCHealth {
	if d == nil || peer == nil || d.ID <= 0 || peer.ID <= 0 {
		return VPCUnknown
	}
	virtual := d.VirtualPeerLink != "" || d.VirtualPeerLinkSource != ""
	if d.ID != peer.ID || virtual != (peer.VirtualPeerLink != "" || peer.VirtualPeerLinkSource != "") {
		return VPCFailed
	}
	if !virtual {
		return VPCReady
	}
	a, b := virtualEndpoints(d), virtualEndpoints(peer)
	if a == VPCFailed || b == VPCFailed {
		return VPCFailed
	}
	if a == VPCUnknown || b == VPCUnknown {
		return VPCUnknown
	}
	if d.VirtualPeerLink != peer.VirtualPeerLinkSource || d.VirtualPeerLinkSource != peer.VirtualPeerLink {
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
	// Keep checking the local member even if a different binding or the
	// peer-link is missing. Only missing evidence can defer the result.
	link, bindings := v.PeerLinkHealth(s.Config), v.MemberBindingHealth(s.Config)
	if link == VPCFailed || bindings == VPCFailed {
		return "", true
	}
	known = link == VPCReady && bindings == VPCReady
	if !v.VirtualPeerLink && len(v.PeerLinks) == 1 {
		ids, ok := ActiveVLANs(v.PeerLinks[0].VLANs)
		if ok && !ids.Contains(uint16(vlan)) {
			return "", true
		}
		known = known && ok
	}
	i := slices.IndexFunc(v.Members, func(m VPCMember) bool { return m.ID == id })
	if i == -1 {
		return "", bindings == VPCReady
	}
	if !v.Members[i].Forwarding() {
		return "", true
	}
	row := &v.Members[i]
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
	if ok && !ids.Contains(uint16(vlan)) {
		return "", true
	}
	if !known || !ok {
		return "", false
	}
	return port, true
}
