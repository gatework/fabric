package endpoint

import (
	"cmp"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// Index a leg once per VLAN and aggregate. A declared pair alone does not
// identify a host attachment: two unrelated orphan ports can learn one MAC.
type legKey struct {
	region, name, port string
	vlan               fabric.VLAN
}

func leg(l Location) legKey {
	return legKey{l.Region, l.Switch, cmp.Or(l.Bundle, l.Port), l.VLAN}
}

type legProof struct {
	domain, member int
	known, active  bool
}

func (x *Index) recordLeg(sw *device.Switch, l Location, expected int) {
	key := leg(l)
	if _, ok := x.legs[key]; ok {
		return
	}
	var proof legProof
	if sw.Configured() && sw.Has(device.DimPortChannels) && sw.Has(device.DimVPC) && key.port != "" {
		proof.known = true
		if d := sw.Config.VPC; d != nil && (expected == 0 || d.ID == expected) {
			proof.domain, proof.member = d.ID, sw.Config.Interfaces[key.port].VPC
			port, known := sw.ActiveVPCPort(d.ID, proof.member, l.VLAN)
			proof.active, proof.known = port == key.port, known
		}
	}
	x.legs[key] = proof
}

// A valid bundle does not prove that this particular host was learned
// there. Track corroboration per lookup, never in the shared leg cache.
type attachment struct {
	port      string
	confirmed bool
}

func (x *Index) dualHoming(rows []Location, switches map[string]attachment, bindingKnown bool) string {
	if len(switches) != 2 {
		return "conflict"
	}
	var domain, member int
	complete := bindingKnown
	for _, l := range rows {
		complete = complete && switches[l.Switch].confirmed
		peer := x.peers[regionSwitch{l.Region, l.Switch}]
		if _, ok := switches[peer]; !ok || peer == l.Switch {
			return "conflict"
		}
		a, b := x.peerDomains[regionSwitch{l.Region, l.Switch}], x.peerDomains[regionSwitch{l.Region, peer}]
		switch a.PairHealth(b) {
		case device.VPCFailed:
			return "conflict"
		case device.VPCUnknown:
			complete = false
		case device.VPCReady:
			// Verify both local legs below.
		}
		p := x.legs[leg(l)]
		if !p.known {
			complete = false
			continue
		}
		if !p.active || domain != 0 && (domain != p.domain || member != p.member) {
			return "conflict"
		}
		domain, member = p.domain, p.member
	}
	if !complete {
		return "incomplete"
	}
	return "dual_homed"
}
