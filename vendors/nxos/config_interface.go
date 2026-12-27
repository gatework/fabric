package nxos

import (
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

func (p *configParser) iface(n *node) {
	name, kind := device.CanonicalInterface(n.rest(1))
	if kind == device.KindNVE {
		p.nve(n, name)
		return
	}
	i, ok := p.cfg.Interfaces[name]
	if !ok {
		i = device.Interface{Name: name, Kind: kind}
	}
	for _, c := range n.children {
		if len(c.children) != 0 {
			unsupported(&i, c.arg(0))
		}
		if p.replay && replayInterface(&i, c) {
			continue
		}
		if !p.ifaceL3(&i, c) && !p.ifaceL2(&i, c) {
			p.ifaceMisc(&i, c)
		}
	}
	p.cfg.Interfaces[name] = i
}

func (p *configParser) ifaceL3(i *device.Interface, c *node) bool {
	switch {
	case c.has("ip", "address"):
		pfx, err := netip.ParsePrefix(c.arg(2))
		if err != nil || len(c.fields) > 4 || len(c.fields) == 4 && c.arg(3) != "secondary" {
			unsupported(i, "ip address")
			return true
		}
		if contains(c.fields, "secondary") {
			i.Secondary = append(i.Secondary, pfx)
		} else {
			i.Addresses = append(i.Addresses, pfx)
		}
	case c.has("vrf", "member"):
		i.VRF = c.arg(2)
		if len(c.fields) != 3 {
			unsupported(i, "vrf member")
		}
	case c.has("fabric", "forwarding", "mode", "anycast-gateway"):
		i.Anycast = true
	case c.has("ip", "forward"):
		i.IPForward = true
	case c.has("no", "ip", "redirects"):
		i.NoRedirects = true
	case c.has("ip", "access-group"):
		if len(c.fields) != 4 || (c.arg(3) != "in" && c.arg(3) != "out") {
			unsupported(i, "ip access-group")
		}
		if c.arg(3) == "out" {
			i.ACLOut = c.arg(2)
		} else {
			i.ACLIn = c.arg(2)
		}
	case c.has("ip", "router", "ospf"):
		o := ospfOf(i)
		o.Process, o.Area = c.arg(3), after(c.fields, "area")
	case c.has("ip", "ospf", "network", "point-to-point"):
		ospfOf(i).PointToPoint = true
	case c.has("ip", "dhcp", "relay", "address"):
		if a, err := netip.ParseAddr(c.arg(4)); err == nil {
			i.DHCPRelays = append(i.DHCPRelays, a)
		} else {
			unsupported(i, "ip dhcp relay")
		}
	default:
		return false
	}
	return true
}

func ospfOf(i *device.Interface) *device.InterfaceOSPF {
	if i.OSPF == nil {
		i.OSPF = &device.InterfaceOSPF{}
	}
	return i.OSPF
}

func (p *configParser) ifaceL2(i *device.Interface, c *node) bool {
	switch {
	case c.text == "switchport":
		i.Layer2, i.Routed = true, false
	case c.text == "no switchport":
		i.Layer2, i.Routed = false, true
	case c.has("switchport", "mode"):
		i.Layer2, i.ModeSet = true, true
		switch c.text {
		case "switchport mode access":
			i.Mode = fabric.PortAccess
		case "switchport mode trunk":
			i.Mode = fabric.PortTrunk
		default:
			unsupported(i, "switchport mode")
		}
	case c.has("switchport", "access", "vlan"):
		i.Layer2 = true
		readPortVLAN(i, &i.AccessVLAN, c, 3)
	case c.has("switchport", "trunk", "native", "vlan"):
		readPortVLAN(i, &i.NativeVLAN, c, 4)
	case c.text == "no switchport trunk native vlan":
		i.NativeVLAN = 0
	case c.text == "no switchport access vlan":
		i.AccessVLAN = 0
	case c.has("switchport", "trunk", "allowed", "vlan"):
		i.AllowedSet = true
		if !trunkAllowed(i, c) {
			unsupported(i, "switchport trunk allowed vlan")
		}
	case c.has("channel-group"):
		if !readChannel(i, c) {
			unsupported(i, "channel-group")
		}
	case c.text == "vpc peer-link":
		i.PeerLink = true
	case c.has("vpc") && len(c.fields) == 2:
		i.VPC = atoi(c.arg(1))
		if i.VPC < 1 || i.VPC > 4096 {
			unsupported(i, "vpc")
		}
	case c.has("spanning-tree", "port", "type"):
		i.STPPortType = joinFrom(c.fields, 3)
		if !slices.Contains([]string{"edge", "edge trunk", "normal", "network"}, i.STPPortType) {
			unsupported(i, "spanning-tree port type")
		}
	case c.text == "no spanning-tree port type":
		i.STPPortType = ""
	default:
		return false
	}
	return true
}

func readPortVLAN(i *device.Interface, dst *fabric.VLAN, c *node, idx int) {
	id, err := fabric.ParseVLAN(c.arg(idx))
	if err != nil || len(c.fields) != idx+1 {
		unsupported(i, "switchport vlan")
		return
	}
	*dst = id
}

func readChannel(i *device.Interface, c *node) bool {
	i.ChannelGroup = atoi(c.arg(1))
	i.ChannelMode = after(c.fields, "mode")
	if i.ChannelGroup < 1 || i.ChannelGroup > 4096 {
		return false
	}
	return len(c.fields) == 2 || len(c.fields) == 4 && c.arg(2) == "mode" &&
		slices.Contains([]string{"active", "passive", "on"}, i.ChannelMode)
}

// trunkAllowed applies one clause of the cumulative VLAN list.
func trunkAllowed(i *device.Interface, c *node) bool {
	op := c.arg(4)
	if len(c.fields) == 5 {
		switch op {
		case "all":
			i.TrunkAllowed = nil
			return true
		case "none":
			i.TrunkAllowed = new(set.Set[uint16])
			return true
		}
	}
	value := op
	modifier := op == "add" || op == "remove" || op == "except"
	if modifier {
		value = c.arg(5)
	}
	if (modifier && len(c.fields) != 6) || (!modifier && len(c.fields) != 5) {
		return false
	}
	list, err := set.Parse[uint16](value)
	if err != nil || list.IsEmpty() || list.Contains(0) {
		return false
	}
	if hi, _ := list.Max(); hi > 4094 {
		return false
	}
	if modifier {
		var current set.Set[uint16]
		if i.TrunkAllowed == nil || op == "except" {
			current = set.New(set.Range[uint16]{Min: 1, Max: 4094})
		} else {
			current = *i.TrunkAllowed
		}
		if op == "add" {
			list = current.Union(list)
		} else {
			list = current.Difference(list)
		}
	}
	i.TrunkAllowed = &list
	return true
}

func (p *configParser) ifaceMisc(i *device.Interface, c *node) {
	switch {
	case c.text == "shutdown":
		i.Admin = device.AdminDown
	case c.text == "no shutdown":
		i.Admin = device.AdminUp
	case c.has("description"):
		i.Description = c.rest(1)
	case c.text == "no description":
		i.Description = ""
	case c.has("mtu"):
		i.MTU = atoi(c.arg(1))
		if i.MTU <= 0 || len(c.fields) != 2 {
			unsupported(i, "mtu")
		}
	case c.text == "no mtu":
		i.MTU = 0
	default:
		// Store only the command family; descriptions, addresses and credentials
		// are never included in template diagnostics.
		name := c.arg(0)
		if name == "no" {
			name = c.arg(1)
		}
		if name == "spanning-tree" && c.has("spanning-tree", "bpdufilter") {
			name = "spanning-tree bpdufilter"
		}
		unsupported(i, name)
	}
}

func unsupported(i *device.Interface, family string) {
	if !slices.Contains(i.Unsupported, family) {
		i.Unsupported = append(i.Unsupported, family)
	}
}
