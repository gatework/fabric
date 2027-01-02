package capacity

import (
	"cmp"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/provision"
)

// Usage is used out of total. A negative Used or a zero Total denotes unknown utilization.
type Usage struct {
	Name  string `json:"name"`
	Used  int    `json:"used"`
	Total int    `json:"total"`
}

// AtLeast compares unrounded utilization with a policy threshold in percent.
// An unknown measurement cannot prove that a threshold was reached.
func (u Usage) AtLeast(percent float64) bool {
	return u.Total > 0 && u.Used >= 0 && 100*float64(u.Used) >= percent*float64(u.Total)
}

// Percent returns display utilization, or -1 when utilization is unknown.
func (u Usage) Percent() float64 {
	if u.Total <= 0 || u.Used < 0 {
		return -1
	}
	return math.Round(1000*float64(u.Used)/float64(u.Total)) / 10
}

// Limits are per-switch platform limits.
type Limits struct {
	VLANs        int `json:"vlans"`
	MACs         int `json:"macs"`
	NVEPeers     int `json:"nve_peers"`
	PortChannels int `json:"port_channels"`
}

// DefaultLimits are conservative Nexus 9000 figures.
func DefaultLimits() Limits {
	return Limits{VLANs: 3967, MACs: 90000, NVEPeers: 256, PortChannels: 511}
}

// Switch is one switch's scale.
type Switch struct {
	Name         string `json:"name"`
	VLANs        Usage  `json:"vlans"`
	Ports        Usage  `json:"ports"`
	MACs         Usage  `json:"macs"`
	NVEPeers     Usage  `json:"nve_peers"`
	PortChannels Usage  `json:"port_channels"`
	// Ethernet ports are classified by observed carrier, reservations and positive idle evidence.
	PortsUp       int `json:"ports_up"`
	PortsReserved int `json:"ports_reserved"`
	PortsIdle     int `json:"ports_idle"`
	PortsUnknown  int `json:"ports_unknown"`
}

// All returns the switch's measures.
func (s Switch) All() []Usage { return []Usage{s.VLANs, s.Ports, s.MACs, s.NVEPeers, s.PortChannels} }

// Region is one region's capacity.
type Region struct {
	Name               string   `json:"name"`
	Pools              []Usage  `json:"pools"`
	Switches           []Switch `json:"switches"`
	SwitchesTotal      int      `json:"switches_total"`
	SwitchesOmitted    int      `json:"switches_omitted"`
	SwitchesIncomplete int      `json:"switches_incomplete"`
	SwitchesAtLimit    int      `json:"switches_at_limit"`
}

// Compute measures a region. intent may be nil, which skips the pools.
func Compute(name string, intent *fabric.Region, switches []*device.Switch, lim Limits) Region {
	r := Region{Name: name, SwitchesTotal: len(switches)}
	if intent != nil {
		r.Pools = pools(intent, switches)
	}
	for _, sw := range switches {
		if sw.Config == nil {
			r.SwitchesIncomplete++
			continue
		}
		s := scale(sw, lim)
		if s.Ports.Used < 0 || s.MACs.Used < 0 || sw.Role.VTEP() && s.NVEPeers.Used < 0 {
			r.SwitchesIncomplete++
		}
		if peak(s) >= 1 {
			r.SwitchesAtLimit++
		}
		r.Switches = append(r.Switches, s)
	}
	return r
}

// Top keeps all regional summaries, including evidence gaps and exhausted
// switches outside the visible portion. Ties are stable across acquisitions.
func Top(regions []Region, n int) []Region {
	out := slices.Clone(regions)
	for i, r := range out {
		rows := slices.Clone(r.Switches)
		slices.SortStableFunc(rows, func(a, b Switch) int {
			return cmp.Or(cmp.Compare(peak(b), peak(a)), cmp.Compare(a.Name, b.Name))
		})
		count := min(max(n, 0), len(rows))
		out[i].SwitchesOmitted = max(r.SwitchesTotal, len(rows)) - count
		out[i].Switches = rows[:count:count]
	}
	return out
}

func peak(s Switch) float64 {
	best := -1.0
	for _, u := range s.All() {
		if u.Total > 0 && u.Used >= 0 {
			best = max(best, float64(u.Used)/float64(u.Total))
		}
	}
	return best
}

func scale(sw *device.Switch, lim Limits) Switch {
	s := Switch{Name: sw.Name}
	cfg := sw.Config
	s.VLANs = Usage{Name: "VLAN", Used: len(cfg.VLANs), Total: lim.VLANs}
	eth, pcs := 0, 0
	ports := sw.State.PortIndex()
	interfacesKnown := sw.Has(device.DimInterfaces)
	idleEvidence := sw.Has(device.DimMACs) && sw.Has(device.DimPortChannels) && sw.NeighborSource() != ""
	discovery := sw.Discovery()
	for name, i := range cfg.Interfaces {
		switch i.Kind {
		case device.KindEthernet:
			if strings.Contains(name, ".") {
				continue
			}
			eth++
			st, observed := ports.Port(name)
			switch {
			case discovery.Conflicted(name):
				s.PortsUnknown++
			case interfacesKnown && observed && st.Up:
				s.PortsUp++
			case i.Reserved() || st.PortChannel != 0 || ports.Member(name) || ports.HasNeighbor(name) || ports.LearnedOn(name) > 0:
				s.PortsReserved++
			case interfacesKnown && observed && st.Disconnected() && idleEvidence:
				s.PortsIdle++
			default:
				s.PortsUnknown++
			}
		case device.KindPortChannel:
			pcs++
		case device.KindOther, device.KindSVI, device.KindLoopback, device.KindNVE, device.KindMgmt:
		}
	}
	s.Ports = Usage{Name: "以太网端口", Used: s.PortsUp + s.PortsReserved, Total: eth}
	if s.PortsUnknown > 0 {
		s.Ports.Used = -1
	}
	s.PortChannels = Usage{Name: "port-channel", Used: pcs, Total: lim.PortChannels}
	s.MACs = Usage{Name: "MAC 表", Total: lim.MACs, Used: -1}
	if sw.Has(device.DimMACs) {
		s.MACs.Used = len(sw.State.MACs)
	}
	s.NVEPeers = Usage{Name: "NVE 对端", Total: lim.NVEPeers, Used: -1}
	if sw.Has(device.DimNVEPeers) && sw.Role.VTEP() {
		s.NVEPeers.Used = len(sw.State.NVEPeers)
	}
	return s
}

func pools(r *fabric.Region, switches []*device.Switch) []Usage {
	claims := provision.NewObservation(switches).Reserved(r)
	usage := func(name string, counts provision.PoolUsage) Usage {
		return Usage{Name: name, Used: counts.Used, Total: counts.Total}
	}
	out := []Usage{usage("VLAN", claims.VLANs)}
	if claims.L3VNIs.Used > 0 || r.Underlay != nil && r.Underlay.Pools.L3VNIs != nil {
		out = append(out, usage("L3VNI", claims.L3VNIs))
	}
	if u := r.Underlay; u != nil {
		anycast := u.Pools.AnycastVTEP
		if !anycast.IsValid() {
			anycast = u.Pools.VTEP
		}
		out = append(out,
			addressPool("router-id 地址池", u.Pools.RouterID, 0, claims.Addresses),
			addressPool("VTEP 地址池", u.Pools.VTEP, 0, claims.Addresses),
			addressPool("anycast VTEP 地址池", anycast, 0, claims.Addresses),
			addressPool("互联子网", u.Pools.Links, u.LinkPrefix, claims.Addresses),
		)
	}
	return append(out, usage("vPC 域号", claims.VPCDomains), usage("port-channel 编号（单机最多）", claims.PortChannels))
}

// Hosts exclude the network address. Subnet allocation excludes an entire
// aligned link block whenever even one of its addresses is already claimed.
func addressPool(name string, pool fabric.Prefix, prefix int, addresses []netip.Addr) Usage {
	u := Usage{Name: name}
	if !pool.IsValid() {
		return u
	}
	host := prefix == 0
	if host {
		prefix = pool.Addr().BitLen()
	}
	width := prefix - pool.Bits()
	if width < 0 || width >= bits.UintSize-1 || prefix > pool.Addr().BitLen() {
		return u
	}
	u.Total = 1 << width
	if host {
		u.Total--
	}
	network := pool.Masked().Addr()
	used := map[netip.Prefix]struct{}{}
	for _, addr := range addresses {
		if pool.Contains(addr) && (!host || addr != network) {
			used[netip.PrefixFrom(addr, prefix).Masked()] = struct{}{}
		}
	}
	u.Used = len(used)
	return u
}
