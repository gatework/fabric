package device

import (
	"cmp"

	"github.com/gatework/fabric"
)

// OSPFLinks indexes directed observations. A router ID alone cannot distinguish
// parallel links, nor can a FULL adjacency on the wrong port prove a link.
type OSPFLinks struct {
	byName    map[string]*Switch
	rows      map[ospfPort][]OSPFNeighbor
	routerIDs map[string]string
	process   string
}

type ospfPort struct{ name, port string }

// IndexOSPF builds one immutable view per region, shared by the topology,
// peer and health reports.
func IndexOSPF(intent *fabric.Region, switches []*Switch) OSPFLinks {
	x := OSPFLinks{
		byName:    make(map[string]*Switch, len(switches)),
		rows:      map[ospfPort][]OSPFNeighbor{},
		routerIDs: map[string]string{},
	}
	if intent != nil && intent.Underlay != nil {
		x.process = intent.Underlay.OSPFProcess
		for _, s := range intent.Switches {
			if s.RouterID.IsValid() {
				x.routerIDs[s.Name] = s.RouterID.String()
			}
		}
	}
	for _, s := range switches {
		x.byName[s.Name] = s
		if !s.Has(DimOSPF) {
			continue
		}
		for _, n := range s.State.OSPF {
			port, _ := CanonicalInterface(n.Interface)
			k := ospfPort{s.Name, port}
			x.rows[k] = append(x.rows[k], n)
		}
	}
	return x
}

// OSPFCheck is one direction of a point-to-point adjacency. An empty reason
// requires a unique, correctly identified FULL observation.
type OSPFCheck struct {
	RouterID, Address, Process, VRF string
	Neighbor                        OSPFNeighbor
	Reason                          string
}

// Unknown distinguishes absent proof from a proven failure.
func (c OSPFCheck) Unknown() bool {
	return c.Reason == "ospf_unavailable" || c.Reason == "identity_unknown" || c.Reason == "reverse_unavailable"
}

// CheckBoth keeps the local witness for display but requires a unique FULL
// observation in both directions before a point-to-point link counts as up.
func (x OSPFLinks) CheckBoth(local, remote fabric.LinkEnd) OSPFCheck {
	c := x.Check(local, remote)
	if c.Reason != "" {
		return c
	}
	reverse := x.Check(remote, local)
	switch {
	case reverse.Unknown():
		c.Reason = "reverse_unavailable"
	case reverse.Reason != "":
		c.Reason = "one_way"
	}
	return c
}

// Check applies the declared underlay first. Without one it uses interface
// and process settings only when the relevant configuration is complete.
func (x OSPFLinks) Check(local, remote fabric.LinkEnd) OSPFCheck {
	sw, peer := x.byName[local.Switch], x.byName[remote.Switch]
	port, _ := CanonicalInterface(local.Interface)
	c := OSPFCheck{Process: x.process, VRF: "default", RouterID: x.routerIDs[remote.Switch]}
	if remote.Address.IsValid() {
		c.Address = remote.Address.Addr().String()
	}
	if sw != nil && sw.Configured() && c.Process == "" {
		i := sw.Config.Interfaces[port]
		if i.OSPF != nil {
			c.Process = i.OSPF.Process
		}
		c.VRF = cmp.Or(i.VRF, c.VRF)
	}
	if peer != nil && peer.Configured() {
		end, _ := CanonicalInterface(remote.Interface)
		i := peer.Config.Interfaces[end]
		if i.OSPF != nil && c.RouterID == "" {
			c.RouterID = peer.Config.OSPF[i.OSPF.Process].RouterID
		}
		if addr, ok := i.Primary(); ok && c.Address == "" {
			c.Address = addr.Addr().String()
		}
	}
	rows := x.rows[ospfPort{local.Switch, port}]
	switch {
	case sw == nil || !sw.Has(DimOSPF):
		c.Reason = "ospf_unavailable"
	case len(rows) == 0:
		c.Reason = "missing_peer"
	case len(rows) != 1:
		c.Reason = "conflicting_rows"
	default:
		n := rows[0]
		c.Neighbor = n
		switch {
		case n.VRF != c.VRF || c.Process != "" && n.Process != c.Process:
			c.Reason = "wrong_process_or_vrf"
		case c.RouterID != "" && n.RouterID != c.RouterID || c.Address != "" && n.Address != c.Address:
			c.Reason = "wrong_peer"
		case !n.Full:
			c.Reason = "not_full"
		case c.RouterID == "" || c.Process == "" || c.Address == "":
			c.Reason = "identity_unknown"
		}
	}
	return c
}
