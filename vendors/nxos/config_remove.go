package nxos

import (
	"net/netip"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// removeTop applies the object removals that occur in configuration commands.
// The running configuration contains the objects left after these commands.
func (p *configParser) removeTop(n *node) bool {
	switch {
	case n.has("default", "interface"), n.has("no", "interface"):
		name, kind := device.CanonicalInterface(n.rest(2))
		if kind == device.KindNVE && p.cfg.NVE != nil && p.cfg.NVE.Name == name {
			p.cfg.NVE = nil
		} else {
			delete(p.cfg.Interfaces, name)
		}
	case n.has("no", "feature"):
		delete(p.cfg.Features, n.rest(2))
	case n.text == "no nv overlay evpn":
		delete(p.cfg.Features, "nv overlay evpn")
	case n.has("no", "vlan"):
		if id, err := fabric.ParseVLAN(n.arg(2)); err == nil {
			delete(p.cfg.VLANs, id)
		}
	case n.has("no", "vrf", "context"):
		delete(p.cfg.VRFs, n.arg(3))
	case n.has("no", "router", "ospf"):
		delete(p.cfg.OSPF, n.arg(3))
	case n.has("no", "router", "bgp"):
		if p.cfg.BGP != nil && p.cfg.BGP.ASN.String() == n.arg(3) {
			p.cfg.BGP = nil
		}
	case n.has("no", "vpc", "domain"):
		if p.cfg.VPC != nil && p.cfg.VPC.ID == atoi(n.arg(3)) {
			p.cfg.VPC = nil
		}
	case n.has("no", "ntp", "server"):
		t := &p.cfg.Management.NTP
		t.Servers = slices.DeleteFunc(t.Servers, func(s device.NTPServer) bool { return s.Address == n.arg(3) })
	case n.has("no", "logging", "server"):
		l := &p.cfg.Management.Logging
		l.Servers = slices.DeleteFunc(l.Servers, func(s device.LogServer) bool { return s.Address == n.arg(3) })
	default:
		return p.removeGlobalSetting(n)
	}
	return true
}

func (p *configParser) removeGlobalSetting(n *node) bool {
	switch {
	case n.text == "no hostname":
		p.cfg.Hostname = ""
	case n.has("no", "clock", "timezone"):
		if p.cfg.Management.Timezone == n.rest(3) {
			p.cfg.Management.Timezone = ""
		}
	case n.has("no", "ip", "domain-name"):
		if p.cfg.Management.DomainName == n.arg(3) {
			p.cfg.Management.DomainName = ""
		}
	case n.text == "no fabric forwarding anycast-gateway-mac":
		p.cfg.AnycastGatewayMAC = ""
	case n.text == "no ntp source-interface":
		p.cfg.Management.NTP.SourceInterface = ""
	case n.text == "no ntp logging":
		p.cfg.Management.NTP.Logging = false
	case n.text == "no logging source-interface":
		p.cfg.Management.Logging.SourceInterface = ""
	case n.text == "no logging origin-id hostname":
		p.cfg.Management.Logging.OriginIDHostname = false
	case n.text == "no logging timestamp":
		p.cfg.Management.Logging.TimestampUnit = ""
	case n.text == "no ip tacacs source-interface":
		p.cfg.Management.TACACS.SourceInterface = ""
	default:
		return false
	}
	return true
}

// without removes one modeled set member and preserves the absent form.
func without[T comparable](items []T, item T) []T {
	items = slices.DeleteFunc(items, func(v T) bool { return v == item })
	if len(items) == 0 {
		return nil
	}
	return items
}

// replayInterface handles commands whose meaning depends on the current
// interface. Positive address commands replace the primary address. A VRF
// change drops all addresses before any later command restores them.
func replayInterface(i *device.Interface, n *node) bool {
	switch {
	case n.has("ip", "address") && !contains(n.fields, "secondary"):
		i.Addresses = nil
		return false
	case n.has("vrf", "member") && i.VRF != n.arg(2):
		i.Addresses, i.Secondary = nil, nil
		return false
	case n.has("no", "vrf", "member") && i.VRF == n.arg(3):
		i.VRF, i.Addresses, i.Secondary = "", nil, nil
	case n.text == "no ip address":
		i.Addresses = nil
	case n.has("no", "ip", "address") && n.arg(4) == "secondary":
		prefix, err := netip.ParsePrefix(n.arg(3))
		if err == nil {
			i.Secondary = without(i.Secondary, prefix)
		}
	case n.text == "no ip forward":
		i.IPForward = false
	case n.text == "no fabric forwarding mode anycast-gateway":
		i.Anycast = false
	case n.has("no", "ip", "access-group") && n.arg(4) == "in" && i.ACLIn == n.arg(3):
		i.ACLIn = ""
	case n.text == "no vpc peer-link":
		i.PeerLink = false
	case n.has("no", "vpc") && i.VPC == atoi(n.arg(2)):
		i.VPC = 0
	case n.text == "no channel-group":
		i.ChannelGroup, i.ChannelMode = 0, ""
	case n.has("no", "ip", "router", "ospf") && i.OSPF != nil && i.OSPF.Process == n.arg(4):
		i.OSPF.Process, i.OSPF.Area = "", ""
	case n.text == "no ip ospf network point-to-point" && i.OSPF != nil:
		i.OSPF.PointToPoint = false
	default:
		return false
	}
	return true
}
