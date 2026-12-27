package rollout

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/set"
)

// Service identifies a bridged VLAN or routed VRF within a single switch.
type Service struct {
	VNI    fabric.VNI `json:"vni"`
	Layer  string     `json:"layer"`
	Domain string     `json:"domain"`
}

func (s Service) String() string {
	return fmt.Sprintf("%s %s [%s]", s.VNI, s.Layer, s.Domain)
}

func compareServices(a, b Service) int {
	return cmp.Or(cmp.Compare(a.VNI, b.VNI), cmp.Compare(a.Layer, b.Layer), cmp.Compare(a.Domain, b.Domain))
}

// Services describes only explicitly configured VNI bindings and static
// EVPN neighbors. Dynamic peer ranges are not individual adjacencies.
type Services struct {
	VNIs  []Service `json:"vnis,omitempty"`
	Peers []string  `json:"peers,omitempty"`
}

// Transition binds reviewed runtime effects, including checkpoint restores.
type Transition struct {
	Added   Services `json:"added"`
	Removed Services `json:"removed"`
}

// Between compares the original configuration with the simulated target.
func Between(before, after *device.Config) (Transition, error) {
	from, to := configured(before), configured(after)
	var delta Transition
	for _, side := range []struct {
		a, b Services
		out  *Services
	}{{from, to, &delta.Removed}, {to, from, &delta.Added}} {
		for _, s := range side.a.VNIs {
			if _, exists := slices.BinarySearchFunc(side.b.VNIs, s, compareServices); exists {
				continue
			}
			if s.Domain == "" {
				return Transition{}, fmt.Errorf("rollout: missing or ambiguous owner for VNI %s", s.VNI)
			}
			side.out.VNIs = append(side.out.VNIs, s)
		}
		for _, peer := range side.a.Peers {
			if _, exists := slices.BinarySearch(side.b.Peers, peer); !exists {
				side.out.Peers = append(side.out.Peers, peer)
			}
		}
	}
	return delta, nil
}

func configured(cfg *device.Config) Services {
	var out Services
	for _, seg := range cfg.Segments() {
		if seg.Member == nil {
			continue
		}
		s := Service{VNI: seg.VNI, Layer: "L2"}
		if seg.Member.AssociateVRF {
			s.Layer, s.Domain = "L3", seg.VRF
		} else if id, ok := seg.VLAN(); ok {
			s.Domain = id.String()
		}
		out.VNIs = append(out.VNIs, s)
	}
	if cfg.BGP != nil {
		for _, key := range slices.Sorted(maps.Keys(cfg.BGP.Neighbors)) {
			if _, err := netip.ParseAddr(key); err == nil {
				out.Peers = append(out.Peers, key)
			}
		}
	}
	return out
}

// Check preserves all previously healthy services except explicit retirements.
// Newly requested services need positive runtime evidence. A down row is
// insufficient to confirm either activation or removal.
func (d Transition) Check(before, after Health) []string {
	before.VNIs = slices.DeleteFunc(slices.Clone(before.VNIs), func(s Service) bool {
		_, ok := slices.BinarySearchFunc(d.Removed.VNIs, s, compareServices)
		return ok
	})
	before.BGPSessions = slices.DeleteFunc(slices.Clone(before.BGPSessions), func(peer string) bool {
		_, ok := slices.BinarySearch(d.Removed.Peers, peer)
		return ok
	})
	out := gate(before, after, d.Removed.VNIs)
	for _, s := range d.Added.VNIs {
		if !slices.Contains(after.VNIs, s) {
			out = append(out, "vni "+s.String()+" not up")
		}
	}
	for _, s := range d.Removed.VNIs {
		// A retired VNI cannot linger under a different domain. The only
		// exception is an explicitly reviewed change of binding.
		present := func(row Service) bool {
			return row.VNI == s.VNI && !slices.Contains(d.Added.VNIs, row)
		}
		if slices.ContainsFunc(after.VNIs, present) || slices.ContainsFunc(after.InactiveVNIs, present) {
			out = append(out, "vni "+s.String()+" still present")
		}
	}
	for _, peer := range d.Added.Peers {
		if !slices.Contains(after.BGPSessions, peer) {
			out = append(out, "evpn session "+peer+" not established")
		}
	}
	for _, peer := range d.Removed.Peers {
		if slices.Contains(after.BGPSessions, peer) || slices.Contains(after.InactivePeers, peer) {
			out = append(out, "evpn session "+peer+" still present")
		}
	}
	return out
}

// Compare compact interval sets. Adding a VLAN or reordering a list is
// harmless. Only an explicitly retired local L2 service may disappear.
func activeLosses(before, after Health, retired []Service) []string {
	var removed set.Builder[uint16]
	for _, svc := range retired {
		if id, err := fabric.ParseVLAN(svc.Domain); svc.Layer == "L2" && err == nil {
			removed.Add(uint16(id), uint16(id))
		}
	}
	allowed := removed.Build()
	var out []string
	for _, key := range slices.Sorted(maps.Keys(before.VPCVLANs)) {
		current, present := after.VPCVLANs[key]
		if !present {
			// Gate already reports a missing link or member.
			if slices.Contains(after.VPCChecks, key) {
				out = append(out, "vpc "+key+" active VLANs unknown")
			}
			continue
		}
		old, valid := device.ActiveVLANs(before.VPCVLANs[key])
		now, ok := device.ActiveVLANs(current)
		if !valid || !ok {
			out = append(out, "vpc "+key+" active VLANs unknown")
		} else if lost := old.Difference(now).Difference(allowed); !lost.IsEmpty() {
			out = append(out, "vpc "+key+" active VLANs "+lost.Compact()+" lost")
		}
	}
	return out
}
