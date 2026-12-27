package maintenance

import (
	"fmt"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// TakeoverProof records the standby forwarding requirement and matching
// runtime row. Binding distinguishes an absent row from an unverified table.
type TakeoverProof struct {
	Peer     string         `json:"peer"`
	Port     string         `json:"port"`
	VLAN     fabric.VLAN    `json:"vlan"`
	VRF      string         `json:"vrf,omitempty"`
	VNI      fabric.VNI     `json:"vni"`
	Binding  device.Binding `json:"binding"`
	Observed device.NVEVNI  `json:"observed,omitzero"`
}

// verifyStandby checks bridged services and, for routed gateways, also
// verifies the peer can carry the configured routing VNI. Check all services
// so a missing proof never masks a confirmed outage on the same trunk.
func (r *Report) verifyStandby(sw, peer *device.Switch, p Port, standby device.Memberships) (active, known bool) {
	ok, complete := true, true
	for _, id := range p.VLANs {
		vlan := fabric.VLAN(id)
		if !vlan.Valid() {
			continue
		}
		vni := sw.Config.VLANs[vlan].VNI
		if vni.Valid() {
			r.verifyMembership(standby, TakeoverProof{Peer: peer.Name, Port: p.Name, VLAN: vlan, VNI: vni}, &ok, &complete)
		}
		vrf := sw.Config.Interfaces[vlan.SVI()].VRF
		if vrf == "" {
			continue
		}
		routed := sw.Config.VRFs[vrf].VNI
		if routed != peer.Config.VRFs[vrf].VNI {
			ok = false
			r.Blockers = append(r.Blockers, fmt.Sprintf("%s 的 VRF %s 双端 L3VNI 不一致", p.Name, vrf))
		} else if routed.Valid() {
			r.verifyMembership(standby, TakeoverProof{Peer: peer.Name, Port: p.Name, VLAN: vlan, VNI: routed, VRF: vrf}, &ok, &complete)
		}
	}
	return ok && complete, !ok || complete
}

func (r *Report) verifyMembership(standby device.Memberships, proof TakeoverProof, ok, complete *bool) {
	vlan := proof.VLAN
	if proof.VRF != "" {
		vlan = 0
	}
	proof.Observed, proof.Binding = standby.Lookup(proof.VNI, vlan, proof.VRF)
	r.Takeover = append(r.Takeover, proof)
	detail := fmt.Sprintf("%s 对端 %s 的 VLAN %s VNI %s", proof.Port, proof.Peer, proof.VLAN, proof.VNI)
	switch {
	case proof.Binding == device.BindingUnknown || proof.Binding == device.BindingMatched && proof.Observed.State != "Up" && proof.Observed.State != "Down":
		*complete = false
		r.Missing = append(r.Missing, detail+" 缺少可确认的运行证据")
	case proof.Binding != device.BindingMatched || !proof.Observed.Up || proof.Observed.State != "Up":
		*ok = false
		r.Blockers = append(r.Blockers, detail+" 的运行绑定缺失、冲突或未上线")
	}
}
