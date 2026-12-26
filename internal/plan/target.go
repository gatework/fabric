package plan

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// ValidateTarget checks prerequisites that cannot be inferred from the
// rendered operations alone, even when a diff would otherwise be empty.
func (d *Desired) ValidateTarget(cfg *device.Config) error {
	if cfg == nil || d == nil {
		return fmt.Errorf("%w: configuration and desired state required", ErrPrerequisite)
	}
	if err := d.checkRemovals(cfg); err != nil {
		return err
	}
	if err := d.checkPeerLinks(cfg); err != nil {
		return err
	}
	for _, id := range d.multicast {
		if !hasMulticastGroup(cfg.NVE, id) {
			return fmt.Errorf("%w: vni %s lacks a known multicast group", ErrPrerequisite, id)
		}
	}
	return nil
}

func hasMulticastGroup(n *device.NVE, vni fabric.VNI) bool {
	if n == nil || n.GlobalIngressBGP {
		return false
	}
	m := n.Members[vni]
	if m.IngressBGP || m.AssociateVRF {
		return false
	}
	group := m.McastGroup
	if group == "" {
		group = n.GlobalMcastGroup
	}
	addr, err := netip.ParseAddr(group)
	return err == nil && addr.Is4() && addr.IsMulticast()
}

func (d *Desired) checkPeerLinks(cfg *device.Config) error {
	for _, name := range sortedKeys(d.Ports) {
		port := d.Ports[name]
		if !port.PeerLink && (port.ChannelGroup == 0 || !d.Ports[fabric.PortChannelName(port.ChannelGroup)].PeerLink) {
			continue
		}
		have := cfg.Interfaces[name]
		if cfg.VPC != nil && cfg.VPC.VirtualPeerLink != "" {
			return fmt.Errorf("%w: replacing an active virtual peer-link", ErrUnsafe)
		}
		if len(have.Unsupported) > 0 || have.VPC != 0 || have.Routed || have.AccessVLAN != 0 ||
			have.VRF != "" || have.OSPF != nil || len(have.Addresses)+len(have.Secondary) != 0 ||
			have.PeerLink && !port.PeerLink || have.ChannelGroup != 0 && have.ChannelGroup != port.ChannelGroup {
			return fmt.Errorf("%w: conflicting peer-link port %s", ErrUnsafe, name)
		}
		if !port.AllVLANs && len(port.VLANs) > 0 {
			continue
		}
		// Without an explicit list, only preserve a proven trunk. Do not
		// guess between opening every VLAN and blocking every VLAN.
		if !have.Layer2 || have.Mode != fabric.PortTrunk ||
			have.TrunkAllowed != nil && (port.AllVLANs || have.TrunkAllowed.IsEmpty()) {
			return fmt.Errorf("%w: cannot determine peer-link VLANs on %s", ErrPrerequisite, name)
		}
	}
	return nil
}

// checkRemovals binds both ends of each retired VLAN/VNI association to
// the same observed L2 segment. A missing segment is already retired.
func (d *Desired) checkRemovals(cfg *device.Config) error {
	for _, addr := range d.Remove.Neighbors {
		if _, keep := d.BGPNeighbors[addr]; keep {
			return fmt.Errorf("%w: retained bgp neighbor %s", ErrUnsafe, addr)
		}
		if ip, err := netip.ParseAddr(addr); err != nil || !ip.Is4() {
			return fmt.Errorf("%w: invalid retired bgp neighbor %q", ErrUnsafe, addr)
		}
	}
	if len(d.Remove.Networks) == 0 {
		return nil
	}
	segments := map[fabric.VNI]device.Segment{}
	for _, seg := range cfg.Segments() {
		segments[seg.VNI] = seg
	}
	for _, vlan := range sortedKeys(d.Remove.Networks) {
		vni := d.Remove.Networks[vlan]
		seg, found := segments[vni]
		_, hasVLAN := cfg.VLANs[vlan]
		_, hasSVI := cfg.Interfaces[vlan.SVI()]
		if !vlan.Valid() || !vni.Valid() || d.retains(vlan, vni) {
			return fmt.Errorf("%w: invalid or retained vlan %s / vni %s", ErrUnsafe, vlan, vni)
		}
		if !found && !hasVLAN && !hasSVI {
			continue
		}
		id, unique := seg.VLAN()
		if !unique || id != vlan || seg.Layer != device.LayerL2 || !cfg.HostVLAN(vlan) || !removableSVI(seg.SVI) {
			return fmt.Errorf("%w: cannot prove ownership of vlan %s / vni %s", ErrUnsafe, vlan, vni)
		}
		if port := vlanUser(cfg, vlan); port != "" {
			return fmt.Errorf("%w: %s still references vlan %s", ErrUnsafe, port, vlan)
		}
	}
	return nil
}

func (d *Desired) retains(vlan fabric.VLAN, vni fabric.VNI) bool {
	_, vlanKept := d.VLANs[vlan]
	_, sviKept := d.SVIs[vlan]
	_, memberKept := d.Members[vni]
	_, evpnKept := d.EVPN[vni]
	if vlanKept || sviKept || memberKept || evpnKept {
		return true
	}
	for _, def := range d.VLANs {
		if def.VNI == vni {
			return true
		}
	}
	for _, vrf := range d.VRFs {
		if vrf.VNI == vni {
			return true
		}
	}
	for _, p := range d.Ports {
		if p.Native == vlan || slices.Contains(p.VLANs, vlan) {
			return true
		}
	}
	return false
}

// checkRetirements requires the previous intent to own observed targets.
// Explicit removal must never adopt and then remove a pre-existing object.
func checkRetirements(before, after *Desired, cfg *device.Config) error {
	for _, addr := range after.Remove.Neighbors {
		if cfg.BGP == nil {
			continue
		}
		have, ok := cfg.BGP.Neighbors[addr]
		old, owned := before.BGPNeighbors[addr]
		if ok && (!owned || cfg.BGP.ASN != before.BGPASN || have.Inherit != old.Inherit || have.KeyDigest != "") {
			return fmt.Errorf("%w: cannot prove ownership of bgp neighbor %s", ErrUnsafe, addr)
		}
	}
	for _, vlan := range sortedKeys(after.Remove.Networks) {
		if _, present := cfg.VLANs[vlan]; present && before.VLANs[vlan].VNI != after.Remove.Networks[vlan] {
			return fmt.Errorf("%w: vlan %s differs from the retired network", ErrUnsafe, vlan)
		}
		old, declared := before.SVIs[vlan]
		have, observed := cfg.Interfaces[vlan.SVI()]
		if observed && (!declared || have.VRF != old.VRF || have.Anycast != old.Anycast ||
			sviOf(have).Address != old.Address || have.ACLIn != old.ACLIn) {
			return fmt.Errorf("%w: %s differs from the retired gateway", ErrUnsafe, vlan.SVI())
		}
	}
	return nil
}

func removableSVI(i *device.Interface) bool {
	return i == nil || len(i.Addresses) <= 1 && len(i.Secondary)+len(i.DHCPRelays)+len(i.Unsupported) == 0 &&
		i.OSPF == nil && i.ACLOut == ""
}

// A trunk with no explicit VLAN filter does not establish ownership of
// any one segment, unlike an access, native or explicitly listed VLAN.
func vlanUser(cfg *device.Config, v fabric.VLAN) string {
	var user string
	for name, i := range cfg.Interfaces {
		if i.PeerLink || i.ChannelGroup != 0 && cfg.Interfaces[fabric.PortChannelName(i.ChannelGroup)].PeerLink {
			continue
		}
		if i.AccessVLAN == v || i.NativeVLAN == v || i.TrunkAllowed != nil && i.TrunkAllowed.Contains(uint16(v)) {
			if user == "" || name < user {
				user = name
			}
		}
	}
	return user
}
