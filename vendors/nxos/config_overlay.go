package nxos

import (
	"net/netip"
	"strings"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

func (p *configParser) anycastMAC(n *node) {
	if mac, err := fabric.ParseMAC(n.arg(3)); err == nil {
		p.cfg.AnycastGatewayMAC = mac
	} else {
		p.malformed = true
	}
}

func (p *configParser) vlanSet(text string) *set.Set[uint16] {
	s, err := set.Parse[uint16](text)
	if err != nil || s.IsEmpty() {
		p.malformed = true
		return nil
	}
	for r := range s.All() {
		if !fabric.VLAN(r.Min).Valid() || !fabric.VLAN(r.Max).Valid() {
			p.malformed = true
			return nil
		}
	}
	return &s
}

func (p *configParser) infraVLANs(n *node) {
	s := p.vlanSet(n.rest(3))
	if s == nil {
		return
	}
	if p.infra == nil {
		p.infra = new(set.Builder[uint16])
		if p.cfg.NVEInfraVLANs != nil {
			p.infra.AddSet(*p.cfg.NVEInfraVLANs)
		}
	}
	p.infra.AddSet(*s)
}

func (p *configParser) vlan(n *node) {
	if n.has("vlan", "configuration") {
		p.unparsed(n)
		return
	}
	ids := p.vlanSet(n.rest(1))
	if ids == nil {
		return
	}
	for r := range ids.All() {
		for id := fabric.VLAN(r.Min); id <= fabric.VLAN(r.Max); id++ {
			v := p.cfg.VLANs[id]
			p.readVLAN(&v, n)
			p.cfg.VLANs[id] = v
		}
	}
}

func (p *configParser) overlayVNI(text string) (fabric.VNI, bool) {
	vni, err := fabric.ParseVNI(text)
	if err != nil {
		p.malformed = true
	}
	return vni, err == nil
}

func (p *configParser) mcastGroup(text string) string {
	group, err := netip.ParseAddr(text)
	if err != nil || !group.Is4() || !group.IsMulticast() {
		p.malformed = true
	}
	return text
}

func (p *configParser) readVLAN(v *device.VLAN, n *node) {
	for _, c := range n.children {
		switch {
		case c.text == "no name":
			v.Name = ""
		case c.text == "no vn-segment":
			v.VNI = 0
		case c.has("name"):
			v.Name = c.rest(1)
		case c.has("vn-segment"):
			if vni, ok := p.overlayVNI(c.arg(1)); ok {
				v.VNI = vni
			}
		case c.has("state"):
			v.Suspended = c.text != "state active"
		case c.text == "shutdown":
			v.Shutdown = true
		case c.text == "no shutdown":
			v.Shutdown = false
		}
	}
}

func (p *configParser) vrf(n *node) {
	name := n.arg(2)
	if name == "" {
		p.malformed = true
		return
	}
	v := p.cfg.VRFs[name]
	for _, c := range n.children {
		switch {
		case c.has("vni"):
			if vni, ok := p.overlayVNI(c.arg(1)); ok {
				v.VNI = vni
			}
		case c.has("no", "vni") && c.arg(2) == v.VNI.String():
			v.VNI = 0
		case c.has("no", "rd") && c.arg(2) == v.RD:
			v.RD = ""
		case c.has("no", "ip", "route"):
			if r, ok := parseStaticRoute(c.fields[3:]); ok {
				v.Routes = without(v.Routes, r)
			}
		case c.has("rd"):
			v.RD = c.arg(1)
		case c.has("ip", "route"):
			if r, ok := parseStaticRoute(c.fields[2:]); ok {
				v.Routes = append(v.Routes, r)
			}
		case c.has("address-family", "ipv4", "unicast"):
			for _, af := range c.children {
				switch {
				case af.has("no", "route-target"):
					v.RouteTargets = without(v.RouteTargets, af.rest(2))
				case af.has("route-target"):
					v.RouteTargets = append(v.RouteTargets, af.rest(1))
				case af.has("export", "vrf"):
					if m := after(af.fields, "map"); m != "" {
						v.Exports = append(v.Exports, m)
					}
				}
			}
		}
	}
	p.cfg.VRFs[name] = v
}

func (p *configParser) staticRoute(vrf string, n *node) {
	r, ok := parseStaticRoute(n.fields[2:])
	if !ok {
		p.unparsed(n)
		return
	}
	v := p.cfg.VRFs[vrf]
	v.Routes = append(v.Routes, r)
	p.cfg.VRFs[vrf] = v
}

// parseStaticRoute reads "PREFIX NEXTHOP [vrf X] [name N] [tag T] [AD]".
func parseStaticRoute(f []string) (device.StaticRoute, bool) {
	if len(f) < 2 {
		return device.StaticRoute{}, false
	}
	prefix, err := netip.ParsePrefix(f[0])
	if err != nil {
		return device.StaticRoute{}, false
	}
	return device.StaticRoute{
		Prefix:     prefix,
		NextHop:    f[1],
		NextHopVRF: after(f, "vrf"),
		Name:       after(f, "name"),
	}, true
}

func (p *configParser) nve(n *node, name string) {
	nve := p.cfg.NVE
	if nve != nil && nve.Name != name {
		p.unparsed(n)
		return
	}
	if nve == nil {
		nve = &device.NVE{Name: name, Members: map[fabric.VNI]device.NVEMember{}}
		p.cfg.NVE = nve
	}
	for _, c := range n.children {
		switch {
		case c.has("shutdown"):
			nve.Shutdown = true
		case c.has("no", "shutdown"):
			nve.Shutdown = false
		case c.has("description"):
			nve.Description = c.rest(1)
		case c.has("source-interface"):
			name, kind := device.CanonicalInterface(c.arg(1))
			if kind != device.KindLoopback || !isDigits(strings.TrimPrefix(name, "loopback")) {
				p.malformed = true
			}
			nve.SourceInterface = name
		case c.has("host-reachability", "protocol", "bgp"):
			nve.HostReachabilityBGP = true
		case c.has("advertise", "virtual-rmac"):
			nve.AdvertiseVirtualRMAC = true
		case c.has("global", "suppress-arp"):
			nve.GlobalSuppressARP = true
		case c.has("global", "ingress-replication", "protocol", "bgp"):
			nve.GlobalIngressBGP = true
		case c.has("global", "mcast-group"):
			nve.GlobalMcastGroup = p.mcastGroup(c.arg(2))
		case c.text == "no host-reachability protocol bgp":
			nve.HostReachabilityBGP = false
		case c.text == "no advertise virtual-rmac":
			nve.AdvertiseVirtualRMAC = false
		case c.text == "no source-interface":
			nve.SourceInterface = ""
		case c.has("no", "member", "vni"):
			if id, ok := p.overlayVNI(c.arg(3)); ok {
				delete(nve.Members, id)
			}
		case c.has("member", "vni"):
			p.nveMember(nve, c)
		}
	}
}

func (p *configParser) nveMember(nve *device.NVE, c *node) {
	vni, ok := p.overlayVNI(c.arg(2))
	if !ok {
		return
	}
	m := nve.Members[vni]
	m.AssociateVRF = contains(c.fields, "associate-vrf")
	if contains(c.fields, "mcast-group") {
		m.McastGroup = p.mcastGroup(after(c.fields, "mcast-group"))
	}
	for _, o := range c.children {
		switch {
		case o.text == "no suppress-arp":
			m.SuppressARP = false
		case o.text == "no ingress-replication protocol bgp":
			m.IngressBGP = false
		case o.has("no", "mcast-group") && o.arg(2) == m.McastGroup:
			m.McastGroup = ""
		case o.has("suppress-arp"):
			m.SuppressARP = true
		case o.has("ingress-replication", "protocol", "bgp"):
			m.IngressBGP = true
		case o.has("mcast-group"):
			m.McastGroup = p.mcastGroup(o.arg(1))
		}
	}
	nve.Members[vni] = m
}

func (p *configParser) evpn(n *node) {
	for _, c := range n.children {
		if c.has("no", "vni") {
			if id, ok := p.overlayVNI(c.arg(2)); ok {
				delete(p.cfg.EVPN, id)
			}
			continue
		}
		if !c.has("vni") {
			continue
		}
		vni, ok := p.overlayVNI(c.arg(1))
		if !ok {
			continue
		}
		e := p.cfg.EVPN[vni]
		for _, o := range c.children {
			switch {
			case o.has("no", "rd") && e.RD == o.arg(2):
				e.RD = ""
			case o.has("no", "route-target"):
				e.RouteTargets = without(e.RouteTargets, o.rest(2))
			case o.has("rd"):
				e.RD = o.arg(1)
			case o.has("route-target"):
				e.RouteTargets = append(e.RouteTargets, o.rest(1))
			}
		}
		p.cfg.EVPN[vni] = e
	}
}

func (p *configParser) vpc(n *node) {
	id := atoiStrict(n.arg(2))
	if id < 1 {
		p.malformed = true
		return
	}
	d := p.cfg.VPC
	if d == nil || d.ID != id {
		d = &device.VPCDomain{ID: id}
	}
	for _, c := range n.children {
		switch {
		case c.text == "no peer-keepalive":
			d.KeepaliveDest, d.KeepaliveSource, d.KeepaliveVRF = "", "", ""
		case c.text == "no virtual peer-link":
			d.VirtualPeerLink, d.VirtualPeerLinkSource, d.VirtualPeerLinkDSCP = "", "", 0
		case c.has("role", "priority"):
			d.RolePriority = atoi(c.arg(2))
		case c.has("peer-keepalive"):
			d.KeepaliveDest = after(c.fields, "destination")
			d.KeepaliveSource = after(c.fields, "source")
			d.KeepaliveVRF = after(c.fields, "vrf")
		case c.has("virtual", "peer-link"):
			d.VirtualPeerLink = after(c.fields, "destination")
			d.VirtualPeerLinkSource = after(c.fields, "source")
			d.VirtualPeerLinkDSCP = atoi(after(c.fields, "dscp"))
		case c.has("delay", "restore") && len(c.fields) == 3:
			d.DelayRestore = atoi(c.arg(2))
		default:
			p.vpcOption(d, c)
		}
	}
	p.cfg.VPC = d
}

func (p *configParser) vpcOption(d *device.VPCDomain, c *node) {
	for _, o := range device.VPCOptions() {
		if c.text == string(o) || c.text == "no "+string(o) {
			d.SetOption(o, !c.has("no"))
			return
		}
	}
	if strings.HasPrefix(c.text, "auto-recovery") {
		d.AutoRecovery = true
	}
}
