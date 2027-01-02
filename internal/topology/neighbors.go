package topology

import (
	"cmp"
	"iter"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// NeighborKind classifies a neighbor by what the adjacency is for.
type NeighborKind uint8

// Neighbor kinds.
const (
	// NeighborExternal is a device outside the fabric: a server, storage,
	// a firewall, a router.
	NeighborExternal NeighborKind = iota
	// NeighborFabricLink is the far end of a link the intent declares.
	NeighborFabricLink
	// NeighborUndeclared is a VTEP–spine adjacency no link declares.
	NeighborUndeclared
	// NeighborPeerLink is the vPC peer seen over a peer-link member.
	NeighborPeerLink
	// NeighborFabric is another fabric switch over a port no link
	// declares, such as a border pair interconnect.
	NeighborFabric
	// NeighborManagement is seen on mgmt0, the shared management segment.
	NeighborManagement
	// NeighborObserved is a neighbor row with no intent to classify its purpose.
	NeighborObserved
)

// String returns the Chinese label.
func (k NeighborKind) String() string {
	switch k {
	case NeighborFabricLink:
		return "fabric 互联"
	case NeighborUndeclared:
		return "未声明互联"
	case NeighborPeerLink:
		return "vPC peer-link"
	case NeighborFabric:
		return "fabric 内"
	case NeighborManagement:
		return "管理网"
	case NeighborObserved:
		return "实测邻居"
	case NeighborExternal:
		return "外部设备"
	default:
		return "外部设备"
	}
}

// MarshalText encodes the label.
func (k NeighborKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Neighbor is one LLDP or CDP adjacency seen from a switch port.
type Neighbor struct {
	Chassis    string       `json:"chassis,omitempty"`
	Protocol   string       `json:"protocol,omitempty"`
	Switch     string       `json:"switch"`
	Port       string       `json:"port"`
	Device     string       `json:"device"`
	RemotePort string       `json:"remote_port"`
	Platform   string       `json:"platform,omitempty"`
	Address    string       `json:"address,omitempty"`
	Kind       NeighborKind `json:"kind"`
	// Bundle is the port-channel the local port is a member of.
	Bundle string `json:"bundle,omitempty"`
	// Speed and Up are the local port's, from "show interface brief".
	Speed string `json:"speed,omitempty"`
	Up    bool   `json:"up"`
	// An observation without a local interface sample must not imply down.
	LocalState string `json:"local_state,omitempty"`
	Redacted   bool   `json:"redacted,omitempty"`
}

// Session is a VTEP's BGP EVPN session to one spine.
type Session struct {
	Spine   string  `json:"spine"`
	Verdict Verdict `json:"verdict"`
	State   string  `json:"state,omitempty"`
	Uptime  string  `json:"uptime,omitempty"`
}

// NeighborSource returns the preferred usable discovery protocol, if any.
// A complete empty table is evidence too. Never replace it with another
// protocol's potentially older neighbors.
func NeighborSource(sw *device.Switch) string { return string(sw.NeighborSource()) }

// Advertisements normalizes both sources once per row without constructing a synthetic CDP table.
// A chassis ID is useful for display but cannot establish a switch name.
func Advertisements(sw *device.Switch) iter.Seq[Neighbor] {
	return func(yield func(Neighbor) bool) {
		send := func(n Neighbor) bool {
			n.Switch = sw.Name
			n.Port, _ = device.CanonicalInterface(n.Port)
			n.RemotePort, _ = device.CanonicalInterface(n.RemotePort)
			return yield(n)
		}
		switch source := NeighborSource(sw); source {
		case "lldp":
			for _, n := range sw.State.LLDP {
				if !send(Neighbor{Protocol: source, Device: NeighborName(n.SystemName), Chassis: n.Chassis, Port: n.LocalPort, RemotePort: n.RemotePort}) {
					return
				}
			}
		case "cdp":
			for _, n := range sw.State.Neighbors {
				if !send(Neighbor{Protocol: source, Device: NeighborName(n.DeviceID), Port: n.LocalPort, RemotePort: n.RemotePort, Platform: n.Platform, Address: cmp.Or(n.Address, n.MgmtAddress)}) {
					return
				}
			}
		}
	}
}

// neighbors lists every selected adjacency of the region's switches.
func neighbors(r *fabric.Region, switches []*device.Switch, links []LinkCheck, e *evidenceSet) []Neighbor {
	declared := map[portKey]bool{}
	undeclared := map[portKey]bool{}
	for _, c := range links {
		k := map[bool]map[portKey]bool{true: undeclared, false: declared}[c.State == StateUndeclared]
		k[portKey{c.A.Switch, c.A.Interface}] = true
		k[portKey{c.B.Switch, c.B.Interface}] = true
	}
	var out []Neighbor
	for _, sw := range switches {
		discovery := sw.Discovery()
		bundles, peerLink := membership(sw)
		for nb := range Advertisements(sw) {
			local := nb.Port
			nb.Bundle = bundles[local]
			nb.LocalState = "unknown"
			if st, ok := e.ports[portKey{sw.Name, local}]; ok {
				nb.Speed, nb.Up = st.Speed, st.Up
				nb.LocalState = "down"
				if st.Up {
					nb.LocalState = "up"
				}
			}
			if discovery.Conflicted(local) {
				nb.LocalState = "unknown"
				nb.Up = false
			}
			if r == nil {
				nb.Kind = NeighborObserved
				out = append(out, nb)
				continue
			}
			_, inFabric := r.Switch(nb.Device)
			k := portKey{sw.Name, local}
			switch {
			case strings.HasPrefix(strings.ToLower(local), "mgmt"):
				nb.Kind = NeighborManagement
			case declared[k]:
				nb.Kind = NeighborFabricLink
			case undeclared[k]:
				nb.Kind = NeighborUndeclared
			case inFabric && nb.Bundle != "" && nb.Bundle == peerLink:
				nb.Kind = NeighborPeerLink
			case inFabric:
				nb.Kind = NeighborFabric
			default:
				nb.Kind = NeighborExternal
			}
			out = append(out, nb)
		}
	}
	slices.SortFunc(out, func(x, y Neighbor) int {
		return cmp.Or(cmp.Compare(x.Switch, y.Switch), cmp.Compare(x.Kind, y.Kind), device.ComparePorts(x.Port, y.Port),
			cmp.Compare(x.Device, y.Device), device.ComparePorts(x.RemotePort, y.RemotePort),
			cmp.Compare(x.Chassis, y.Chassis), cmp.Compare(y.Address, x.Address), cmp.Compare(y.Platform, x.Platform))
	})
	// Repeated aliases of a neighbor describe one wire. Prefer rows that
	// carry an address and platform, independent of the order received.
	return slices.CompactFunc(out, func(a, b Neighbor) bool {
		return a.Switch == b.Switch && a.Port == b.Port && a.Device == b.Device && a.RemotePort == b.RemotePort && a.Chassis == b.Chassis
	})
}

// Observe returns reported adjacencies only. In a scoped query an advertisement
// cannot grant access to a remote device or extend the set of selected switches.
func Observe(region string, switches []*device.Switch, restricted bool) Audit {
	a := Audit{Region: region, Expectations: "unknown", Discovery: map[string]device.Discovery{}}
	counts := make(map[string]int, len(switches))
	ev := &evidenceSet{ports: ports{}}
	for _, sw := range switches {
		counts[sw.Name]++
		a.Discovery[sw.Name] = sw.Discovery()
		indexPorts(sw, ev.ports)
		if protocol := NeighborSource(sw); protocol != "" {
			if a.Source == "" {
				a.Source = protocol
			} else if a.Source != protocol {
				a.Source = "lldp/cdp"
			}
			a.Observed = append(a.Observed, sw.Name)
		} else {
			a.Unobserved = append(a.Unobserved, sw.Name)
		}
	}
	a.Neighbors = neighbors(nil, switches, nil, ev)
	for i := range a.Neighbors {
		n := &a.Neighbors[i]
		if counts[n.Switch] != 1 {
			n.LocalState, n.Speed, n.Up = "unknown", "", false
		}
		if restricted {
			n.Address, n.Platform, n.Chassis = "", "", ""
			if n.Device == "" || n.Device == n.Switch || counts[n.Device] != 1 {
				n.Device, n.RemotePort, n.Redacted = "", "", true
			}
		}
	}
	return a
}

// membership maps member ports to their port-channel and returns the
// vPC peer-link's port-channel.
func membership(sw *device.Switch) (map[string]string, string) {
	out := map[string]string{}
	for _, p := range sw.State.PortChannels {
		name, _ := device.CanonicalInterface(p.Name)
		for _, m := range p.Members {
			port, _ := device.CanonicalInterface(m.Port)
			out[port] = name
		}
	}
	peer := ""
	if v := sw.State.VPC; v != nil {
		for _, l := range v.PeerLinks {
			peer, _ = device.CanonicalInterface(l.Port)
		}
	}
	return out, peer
}

// sessions finds each VTEP's BGP EVPN session to every spine by the
// spine's router ID.
func sessions(r *fabric.Region, sw *device.Switch) []Session {
	var out []Session
	for _, sp := range r.ByRole(fabric.RoleSpine) {
		s := Session{Spine: sp.Name}
		if sw == nil || !sw.Has(device.DimBGP) || !sp.RouterID.IsValid() {
			out = append(out, s)
			continue
		}
		s.Verdict, s.State = VerdictFail, "无会话"
		for _, n := range sw.State.BGP.Neighbors {
			if n.Address != sp.RouterID.String() {
				continue
			}
			s.Uptime = n.UpDown
			if n.Established {
				s.Verdict, s.State = VerdictOK, "Established"
			} else {
				s.State = cmp.Or(n.State, "未建立")
			}
		}
		out = append(out, s)
	}
	return out
}
