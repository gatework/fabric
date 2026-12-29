package deploy

import (
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
)

// A reviewed repair may need to run while the link is down. VLAN-only
// changes on the peer-link and user access never count as repairs.
func repairsVPC(it *review.Item) bool {
	if len(it.AccessTargets) != 0 {
		return false
	}
	if createsPeerLink(it) {
		return true
	}
	for _, op := range it.Ops {
		p, ok := op.(plan.VPCDomainOp)
		if ok && p.Have != nil && p.Want != nil {
			return p.Have.KeepaliveDest != p.Want.KeepaliveDest || p.Have.KeepaliveSource != p.Want.KeepaliveSource ||
				p.Have.VirtualPeerLink != p.Want.VirtualPeerLink || p.Have.VirtualPeerLinkSource != p.Want.VirtualPeerLinkSource
		}
	}
	return false
}

// A new peer-link cannot form until both sides have been configured. Only
// explicit creation qualifies, never an existing trunk gaining a VLAN or a
// server assignment relying on an established domain.
func createsPeerLink(it *review.Item) bool {
	if it == nil || len(it.AccessTargets) != 0 {
		return false
	}
	for _, op := range it.Ops {
		switch p := op.(type) {
		case plan.VPCDomainOp:
			if p.Want != nil && (p.Have == nil || p.Want.VirtualPeerLink != "" && p.Have.VirtualPeerLink == "") {
				return true
			}
		case plan.PortOp:
			if p.Want != nil && p.Want.PeerLink && (p.Have == nil || !p.Have.PeerLink) {
				return true
			}
		}
	}
	return false
}

// The execution gate and independent verification use the same reviewed
// retirement allowances. An ordinary change never gets a restore exception.
func healthLosses(b *review.Bundle, it *review.Item, before, after rollout.Health, cfg *device.Config) []string {
	if b.RestoreHealth != nil {
		return it.Services.CheckRestore(before, after, *b.RestoreHealth, cfg)
	}
	return it.Services.Check(before, after)
}
