package provision

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

type templateInventory struct {
	switches map[string]*device.Switch
	peers    map[string]string
	uplinks  map[string]bool
}

func newTemplateInventory(in *fabric.Intent, switches []*device.Switch) (*templateInventory, error) {
	x := &templateInventory{switches: map[string]*device.Switch{}, peers: map[string]string{}, uplinks: map[string]bool{}}
	for _, sw := range switches {
		if sw != nil && sw.Configured() {
			if _, found := x.switches[sw.Name]; found {
				return nil, fmt.Errorf("%w: ambiguous backup hostname %q", ErrConflict, sw.Name)
			}
			x.switches[sw.Name] = sw
		}
	}
	if in == nil {
		return x, nil
	}
	for _, region := range in.Regions {
		for _, pair := range region.VPCPairs {
			for _, m := range pair.Members {
				x.peers[m.Switch] = pair.Other(m.Switch)
				for _, port := range m.PeerLinkPorts {
					x.uplinks[m.Switch+":"+port] = true
				}
			}
		}
		for _, link := range region.Links {
			x.uplinks[link.A.Switch+":"+link.A.Interface] = true
			x.uplinks[link.B.Switch+":"+link.B.Interface] = true
		}
	}
	return x, nil
}

func (x *templateInventory) hostPort(s *device.Switch, i device.Interface) bool {
	return (i.Kind == device.KindEthernet || i.Kind == device.KindPortChannel) && i.Layer2 && !i.Routed &&
		!i.PeerLink && !x.uplinks[s.Name+":"+i.Name] && len(i.Addresses)+len(i.Secondary) == 0 && i.OSPF == nil && i.VRF == ""
}

func (x *templateInventory) peer(s *device.Switch) *device.Switch {
	d := s.Config.VPC
	if d == nil {
		return nil
	}
	if name := x.peers[s.Name]; name != "" {
		p := x.switches[name]
		if p != nil && p.Config.VPC != nil && p.Config.VPC.ID == d.ID {
			o := p.Config.VPC
			if (o.KeepaliveSource == "" || d.KeepaliveDest == "" || o.KeepaliveSource == d.KeepaliveDest) &&
				(o.KeepaliveDest == "" || d.KeepaliveSource == "" || o.KeepaliveDest == d.KeepaliveSource) {
				return p
			}
		}
		return nil
	}
	var peer *device.Switch
	if d.KeepaliveSource == "" || d.KeepaliveDest == "" || d.KeepaliveSource == d.KeepaliveDest {
		return nil
	}
	for _, p := range x.switches {
		o := p.Config.VPC
		if p == s || o == nil || d.ID != o.ID || o.KeepaliveSource != d.KeepaliveDest || o.KeepaliveDest != d.KeepaliveSource {
			continue
		}
		if peer != nil {
			return nil
		}
		peer = p
	}
	return peer
}

func templateL2(i device.Interface) AccessLink {
	l := AccessLink{Kind: "port", Mode: i.Mode.String(), MTU: i.MTU, STP: i.STPPortType}
	if i.Mode == fabric.PortAccess {
		l.VLANs = cmp.Or(i.AccessVLAN, fabric.VLAN(1)).String()
	} else {
		l.NativeVLAN = int(i.NativeVLAN)
		if i.TrunkAllowed == nil {
			l.AllVLANs = true
		} else {
			l.VLANs = i.TrunkAllowed.Compact()
		}
	}
	return l
}

func (x *templateInventory) sample(sw *device.Switch, i device.Interface) (AccessLink, []string) {
	link := templateL2(i)
	ref := sw.Name + ":" + i.Name
	refs := []string{ref}
	link.Issues = templateIssues(ref, i)
	if i.Kind == device.KindEthernet {
		link.Members = []AccessMember{{}}
		return link, refs
	}
	link.Kind = "port-channel"
	members := x.bundleMembers(sw, i, &link, &refs, "SWITCH_A")
	if i.VPC == 0 {
		return link, refs
	}
	link.Kind = "vpc"
	peer := x.peer(sw)
	if peer == nil {
		link.Issues = append(link.Issues, ref+" 缺少可核实的 vPC 对端配置")
		return link, refs
	}
	po, ok := uniquePeerBundle(peer, i.VPC)
	if !ok || !x.hostPort(peer, po) {
		link.Issues = append(link.Issues, ref+" 在 "+peer.Name+" 上缺少唯一的业务聚合口")
		return link, refs
	}
	otherRef := peer.Name + ":" + po.Name
	refs = append(refs, otherRef)
	link.Issues = append(link.Issues, templateIssues(otherRef, po)...)
	other := templateL2(po)
	compareTemplateL2(&link, other, ref+" / "+otherRef)
	peerCount := x.bundleMembers(peer, po, &link, &refs, "SWITCH_B")
	if members != peerCount {
		link.Issues = append(link.Issues, ref+" / "+otherRef+" 双方成员数量不一致")
	}
	return link, refs
}

func uniquePeerBundle(sw *device.Switch, vpc int) (device.Interface, bool) {
	var match device.Interface
	for _, i := range sw.Config.Interfaces {
		if i.Kind == device.KindPortChannel && i.VPC == vpc {
			if match.Name != "" {
				return device.Interface{}, false
			}
			match = i
		}
	}
	return match, match.Name != ""
}

func compareTemplateL2(link *AccessLink, other AccessLink, ref string) {
	if link.Mode != other.Mode || link.VLANs != other.VLANs || link.NativeVLAN != other.NativeVLAN || link.AllVLANs != other.AllVLANs {
		link.Issues = append(link.Issues, ref+" 模式、VLAN 或 native VLAN 不一致")
	}
	if link.MTU != other.MTU || link.STP != other.STP {
		link.Issues = append(link.Issues, ref+" MTU 或 STP 不一致")
	}
}

func (x *templateInventory) bundleMembers(sw *device.Switch, po device.Interface, link *AccessLink, refs *[]string, side string) int {
	n := 0
	for _, name := range slices.SortedFunc(maps.Keys(sw.Config.Interfaces), device.ComparePorts) {
		m := sw.Config.Interfaces[name]
		if m.Kind != device.KindEthernet || m.ChannelGroup == 0 || fabric.PortChannelName(m.ChannelGroup) != po.Name {
			continue
		}
		ref := sw.Name + ":" + m.Name
		mode := cmp.Or(m.ChannelMode, "static")
		if len(link.Members) == 0 {
			link.MemberSTP, link.ChannelMode = m.STPPortType, mode
		}
		if link.MemberSTP != m.STPPortType || link.ChannelMode != mode {
			link.Issues = append(link.Issues, ref+" 成员 STP 或聚合模式不一致")
		}
		if issue := memberConflict(po, m); issue != "" {
			link.Issues = append(link.Issues, ref+" 与 "+po.Name+" 的"+issue+"不一致")
		}
		if m.Routed || m.PeerLink || x.uplinks[ref] || m.OSPF != nil || len(m.Addresses)+len(m.Secondary) != 0 {
			link.Issues = append(link.Issues, ref+" 不是服务器二层成员口")
		}
		link.Issues = append(link.Issues, templateIssues(ref, m)...)
		link.Members = append(link.Members, AccessMember{Switch: side})
		*refs = append(*refs, ref)
		n++
	}
	if n == 0 {
		link.Issues = append(link.Issues, sw.Name+":"+po.Name+" 无物理成员配置")
	}
	return n
}

// Members may inherit mode, VLANs and MTU from their logical port.
func memberConflict(po, m device.Interface) string {
	switch {
	case m.ModeSet && m.Mode != po.Mode:
		return "端口模式"
	case m.AccessVLAN != 0 && (po.Mode != fabric.PortAccess || m.AccessVLAN != cmp.Or(po.AccessVLAN, fabric.VLAN(1))):
		return "access VLAN"
	case m.NativeVLAN != 0 && (po.Mode != fabric.PortTrunk || m.NativeVLAN != cmp.Or(po.NativeVLAN, fabric.VLAN(1))):
		return "native VLAN"
	case m.AllowedSet && po.Mode != fabric.PortTrunk:
		return "trunk 放行列表"
	case m.MTU != 0 && m.MTU != po.MTU:
		return "MTU"
	}
	if m.AllowedSet {
		if (m.TrunkAllowed == nil) != (po.TrunkAllowed == nil) || m.TrunkAllowed != nil && !m.TrunkAllowed.Equal(po.TrunkAllowed) {
			return "trunk 放行列表"
		}
	}
	return ""
}

func templateIssues(ref string, i device.Interface) []string {
	var issues []string
	for _, attr := range i.Unsupported {
		issues = append(issues, ref+" 不支持的接口属性 "+attr)
	}
	switch i.STPPortType {
	case "", "normal", "edge", "edge trunk":
	default:
		issues = append(issues, ref+" 不支持的 STP 类型")
	}
	switch i.ChannelMode {
	case "", "active", "passive", "on":
	default:
		issues = append(issues, ref+" 不支持的聚合模式")
	}
	if i.VPC > 0 && fabric.PortChannelName(i.VPC) != i.Name {
		issues = append(issues, ref+" vPC 编号与聚合口编号不同")
	}
	if i.ChannelGroup == 0 || i.ModeSet {
		if i.Mode == fabric.PortAccess && (i.NativeVLAN != 0 || i.AllowedSet) ||
			i.Mode == fabric.PortTrunk && i.AccessVLAN != 0 {
			issues = append(issues, ref+" 存在另一种端口模式的 VLAN 配置")
		}
	}
	if i.Mode == fabric.PortTrunk && i.TrunkAllowed != nil && i.TrunkAllowed.IsEmpty() {
		issues = append(issues, ref+" trunk 放行列表为空")
	}
	if i.ACLIn != "" || i.ACLOut != "" || i.Anycast || i.IPForward || i.NoRedirects || len(i.DHCPRelays) > 0 {
		issues = append(issues, ref+" 含额外三层配置")
	}
	return issues
}
