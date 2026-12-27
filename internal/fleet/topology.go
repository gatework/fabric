package fleet

import (
	"fmt"
	"net/netip"

	"github.com/gatework/fabric"
)

// TopologyScope limits reads before opening snapshots or sessions. For a spine,
// the other uplinks of its directly connected leaves establish redundancy.
// The caller must intersect this scope with its authorized inventory.
func TopologyScope(in *fabric.Intent, region, root string) (map[netip.Addr]bool, error) {
	if in == nil {
		return nil, fmt.Errorf("fabric: 拓扑检查需要意图")
	}
	members := make(map[netip.Addr]bool)
	for _, r := range in.Regions {
		if region != "" && r.Name != region {
			continue
		}
		if root == "" {
			for _, sw := range r.Switches {
				members[sw.Mgmt.Addr] = true
			}
			continue
		}
		sw, ok := r.Switch(root)
		if !ok {
			continue
		}
		wanted := topologyPeers(r, root, sw.Role == fabric.RoleSpine)
		for _, s := range r.Switches {
			if wanted[s.Name] {
				members[s.Mgmt.Addr] = true
			}
		}
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("fabric: 意图范围内没有匹配的交换机（区域 %q，交换机 %q）", region, root)
	}
	return members, nil
}

func topologyPeers(r *fabric.Region, root string, spine bool) map[string]bool {
	wanted := map[string]bool{root: true}
	neighbors := map[string]bool{}
	for _, l := range r.Links {
		if l.A.Switch == root {
			neighbors[l.B.Switch] = true
		}
		if l.B.Switch == root {
			neighbors[l.A.Switch] = true
		}
	}
	for name := range neighbors {
		wanted[name] = true
	}
	if spine {
		for _, l := range r.Links {
			if neighbors[l.A.Switch] || neighbors[l.B.Switch] {
				wanted[l.A.Switch], wanted[l.B.Switch] = true, true
			}
		}
	}
	if peer, ok := r.Peer(root); ok {
		wanted[peer] = true
	}
	return wanted
}
