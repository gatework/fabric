package review

import (
	"fmt"
	"net/netip"
)

// A plan that predates endpoint identity or peer lease binding must be
// regenerated. Guessing either from the live fleet would bypass review.
func (b *Bundle) validateDeploymentEvidence() error {
	items := b.IndexItems()
	for _, it := range b.Items {
		if len(it.EndpointIDs) != it.Impact.Endpoints {
			return fmt.Errorf("%w: missing endpoint evidence for %s", ErrTampered, it.Member.Name)
		}
		for i, id := range it.EndpointIDs {
			if !id.Valid() || i > 0 && id <= it.EndpointIDs[i-1] {
				return fmt.Errorf("%w: invalid endpoint evidence for %s", ErrTampered, it.Member.Name)
			}
		}
		if !it.validPeer(items) {
			return fmt.Errorf("%w: invalid vPC peer lease for %s", ErrTampered, it.Member.Name)
		}
	}
	return nil
}

func (it *Item) validPeer(items map[string]*Item) bool {
	if it.Member.VPCPeer == "" {
		return it.PeerMgmt == "" && it.Peer == nil
	}
	addr, err := netip.ParseAddr(it.PeerMgmt)
	if err != nil || addr.Unmap().String() != it.PeerMgmt || addr == it.Plan.Target().Mgmt.Unmap() {
		return false
	}
	if other := items[it.Member.VPCPeer]; other != nil {
		return it.Peer == nil && other.Member.VPCPeer == it.Member.Name && addr == other.Plan.Target().Mgmt.Unmap()
	}
	return it.Peer == nil || addr == it.Peer.Device.Mgmt.Unmap()
}
