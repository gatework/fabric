package provision

import (
	"net/netip"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
)

// PoolUsage counts distinct reservations within an automatic numbering pool.
type PoolUsage struct {
	Used, Total int
}

// Reservations reports the same claims that constrain automatic allocation.
// PortChannels is the peak per-switch usage, since switches can reuse IDs.
type Reservations struct {
	VLANs, L3VNIs, VPCDomains, PortChannels PoolUsage
	Addresses                               []netip.Addr
}

func vlanPool(r *fabric.Region) set.Set[uint16] {
	if r.Underlay != nil && r.Underlay.Pools.VLANs != nil {
		return *r.Underlay.Pools.VLANs
	}
	return set.New(set.Range[uint16]{Min: 2, Max: 3967})
}

func l3vniPool(r *fabric.Region) set.Set[uint32] {
	if r.Underlay != nil && r.Underlay.Pools.L3VNIs != nil {
		return *r.Underlay.Pools.L3VNIs
	}
	return set.New(set.Range[uint32]{Min: 50000, Max: 59999})
}

func poolUsage[T uint16 | uint32](pool, used set.Set[T]) PoolUsage {
	total, _ := pool.Size()
	reserved, _ := pool.Intersection(used).Size()
	return PoolUsage{Used: int(reserved), Total: int(total)}
}

// Reserved returns a read-only summary for one region. A nil observation
// restricts the calculation to the intent.
func (o *Observation) Reserved(r *fabric.Region) Reservations {
	pool := portChannelPool(r)
	channels := poolUsage(pool, set.Set[uint16]{})
	for _, sw := range r.Switches {
		var used set.Builder[uint16]
		collectPortChannels(&used, r, o, []string{sw.Name})
		channels.Used = max(channels.Used, poolUsage(pool, used.Build()).Used)
	}
	return Reservations{
		VLANs:        poolUsage(vlanPool(r), usedVLANs(r, o)),
		L3VNIs:       poolUsage(l3vniPool(r), usedVNIs(r, o)),
		VPCDomains:   poolUsage(domainPool(r), usedDomains(r, o)),
		PortChannels: channels,
		Addresses:    underlayAddresses(r, o),
	}
}
