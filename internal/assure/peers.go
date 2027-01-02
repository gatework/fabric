package assure

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/topology"
)

// InspectPeers evaluates one authorized region. Every result refers to a
// local endpoint. Observations outside a managed underlay cannot establish
// the completeness of the neighbor set.
func InspectPeers(region string, intent *fabric.Region, switches []*device.Switch) []Inspection {
	// vPC assignments have their own declaration, independent of managed links.
	design := intent
	if design != nil && design.Underlay == nil {
		design = nil
	}
	rows := inspectLinks(region, design, switches)
	rows = append(rows, inspectSessions(region, design, switches)...)
	for _, sw := range switches {
		base := Inspection{Region: region, Switch: sw.Name, Layer: "overlay", Protocol: "nve"}
		if !sw.Configured() {
			rows = append(rows, base.result("configuration", "unknown", "configuration_unavailable", "", ""))
		}
		if sw.Has(device.DimNVEVNIs) {
			for _, v := range sw.State.NVEVNIs {
				row := base
				row.VNI, row.Interface = v.VNI, v.Interface
				status, why := "observed", ""
				if !v.Up || v.Unconfigured {
					status, why = "fail", "vni_down"
				}
				rows = append(rows, row.result("vni", status, why, "", v.Layer+" "+v.Domain+" "+v.State))
			}
		} else if sw.Role.VTEP() || sw.Configured() && sw.Config.NVE != nil {
			rows = append(rows, base.result("vni", "unknown", "vni_unavailable", "", ""))
		}
		if v, ok := inspectVPC(base, intent, sw); ok {
			rows = append(rows, v)
		}
	}
	return sortedInspections(rows)
}

func inspectVPC(base Inspection, r *fabric.Region, sw *device.Switch) (Inspection, bool) {
	base.Protocol = "vpc"
	domain := 0
	if r != nil {
		if pair, ok := r.Pair(sw.Name); ok {
			domain, base.Peer = pair.Domain, pair.Other(sw.Name)
		}
	}
	v := sw.State.VPC
	if domain == 0 && v == nil && (!sw.Configured() || sw.Config.VPC == nil) {
		return Inspection{}, false
	}
	if !sw.Has(device.DimVPC) || !sw.Configured() || v == nil {
		return base.result("vpc", "unknown", "vpc_unavailable", "", ""), true
	}
	h := v.DomainHealth(sw.Config)
	if h == device.VPCReady {
		h = v.MemberBindingHealth(sw.Config)
	}
	actual := fmt.Sprintf("domain %d, peer=%t, keepalive=%t", v.DomainID, v.PeerOK, v.KeepaliveOK)
	switch {
	case domain != 0 && v.DomainID != domain:
		return base.result("vpc", "fail", "wrong_domain", fmt.Sprint(domain), actual), true
	case h == device.VPCFailed:
		return base.result("vpc", "fail", "vpc_inconsistent", "", actual), true
	case h == device.VPCUnknown:
		return base.result("vpc", "unknown", "vpc_unavailable", "", actual), true
	default:
		return base.result("vpc", "ok", "", "", actual), true
	}
}

func inspectLinks(region string, intent *fabric.Region, switches []*device.Switch) []Inspection {
	var rows []Inspection
	known := map[[2]string]bool{}
	if intent != nil {
		ospf := device.IndexOSPF(intent, switches)
		sources := map[string]string{}
		for _, sw := range switches {
			sources[sw.Name] = topology.NeighborSource(sw)
		}
		audit := topology.Run(intent, switches)
		for _, link := range audit.Links {
			for _, pair := range []fabric.LinkView{{Local: link.A, Remote: link.B}, {Local: link.B, Remote: link.A}} {
				local, remote := pair.Local, pair.Remote
				base := Inspection{Region: region, Switch: local.Switch, Interface: local.Interface,
					Peer: remote.Switch, Layer: "underlay", Protocol: cmp.Or(sources[local.Switch], "neighbor")}
				rows = append(rows, linkChecks(base, remote, link)...)
				known[[2]string{local.Switch, local.Interface}] = true
				rows = append(rows, ospfCheck(base, ospf, local, remote))
			}
		}
	}
	for _, sw := range switches {
		rows = append(rows, observedLinks(region, intent, sw, known)...)
	}
	return rows
}

func linkChecks(base Inspection, remote fabric.LinkEnd, link topology.LinkCheck) []Inspection {
	var rows []Inspection
	for _, p := range link.Layers {
		if p.Layer == topology.LayerRouting {
			continue
		}
		item := map[topology.Layer]string{topology.LayerPhysical: "port", topology.LayerNeighbor: base.Protocol, topology.LayerConfig: "link_config"}[p.Layer]
		why := ""
		switch p.Verdict {
		case topology.VerdictUnknown:
			why = "link_unavailable"
		case topology.VerdictFail:
			why = "link_mismatch"
		case topology.VerdictOK:
		}
		rows = append(rows, base.result(item, p.Verdict.Code(), why, remote.Interface, p.Evidence))
	}

	return rows
}

func ospfCheck(base Inspection, ospf device.OSPFLinks, local, remote fabric.LinkEnd) Inspection {
	a := ospf.CheckBoth(local, remote)
	base.Protocol, base.VRF, base.Address = "ospf", a.VRF, a.RouterID
	want := fmt.Sprintf("%s %s %s FULL", a.Process, a.RouterID, a.Address)
	got := fmt.Sprintf("%s %s %s %s", a.Neighbor.Process, a.Neighbor.RouterID, a.Neighbor.Address, a.Neighbor.State)
	status, why := "ok", ""
	switch {
	case a.Unknown():
		status, why = "unknown", a.Reason
	case a.Reason != "":
		status, why = "fail", a.Reason
	}
	return base.result("ospf", status, why, want, strings.TrimSpace(got))
}

func observedLinks(region string, intent *fabric.Region, sw *device.Switch, known map[[2]string]bool) []Inspection {
	var rows []Inspection
	base := Inspection{Region: region, Switch: sw.Name, Layer: "underlay", Protocol: "ospf"}
	if !sw.Has(device.DimOSPF) && (!sw.Configured() || len(sw.Config.OSPF) > 0) {
		rows = append(rows, base.result("ospf", "unknown", "ospf_unavailable", "", ""))
	}
	if sw.Has(device.DimOSPF) {
		for _, n := range sw.State.OSPF {
			port, _ := device.CanonicalInterface(n.Interface)
			if known[[2]string{sw.Name, port}] {
				continue
			}
			row := base
			row.Interface, row.VRF, row.Peer, row.Address = port, n.VRF, n.RouterID, n.Address
			status, why := "observed", ""
			if !n.Full {
				status, why = "fail", "not_full"
			}
			rows = append(rows, row.result("ospf", status, why, "", n.Process+" "+n.State))
		}
	}
	if intent == nil {
		base.Protocol = cmp.Or(topology.NeighborSource(sw), "neighbor")
		if base.Protocol == "neighbor" {
			rows = append(rows, base.result(base.Protocol, "unknown", "link_unavailable", "", ""))
			return rows
		}
		discovery := sw.Discovery()
		for n := range topology.Advertisements(sw) {
			row := base
			row.Interface, row.Peer = n.Port, n.Device
			status, why := "observed", ""
			if p, ok := sw.State.Port(n.Port); !ok || !sw.Has(device.DimInterfaces) {
				status, why = "unknown", "link_unavailable"
			} else if !p.Up {
				status, why = "fail", "link_mismatch"
			}
			if discovery.Conflicted(n.Port) {
				status, why = "unknown", "neighbor_conflict"
			}
			rows = append(rows, row.result(base.Protocol, status, why, "", n.RemotePort))
		}
	}
	return rows
}

// A session key identifies one local view of one address family.
type sessionKey struct{ local, protocol, address string }
type peerSession struct {
	Inspection
	owners  []string
	reverse string
	seen    bool
}

func inspectSessions(region string, r *fabric.Region, switches []*device.Switch) []Inspection {
	table := sessionTable{}
	var out []Inspection
	byName := make(map[string]*device.Switch, len(switches))
	for _, s := range switches {
		byName[s.Name] = s
	}
	if r != nil {
		expectedSessions(r, table)
	}
	for _, sw := range switches {
		base := Inspection{Region: region, Switch: sw.Name, Layer: "overlay"}
		if !sw.Has(device.DimBGP) && (!sw.Configured() || sw.Config.BGP != nil) {
			base.Protocol = "bgp"
			out = append(out, base.result("bgp", "unknown", "bgp_unavailable", "", ""))
		}
		if !sw.Has(device.DimNVEPeers) && (!sw.Configured() || sw.Config.NVE != nil) {
			base.Protocol = "nve"
			out = append(out, base.result("nve", "unknown", "nve_unavailable", "", ""))
		}
		table.read(r, sw)
	}
	for k, row := range table {
		row.Layer, row.Region, row.Switch, row.Protocol, row.Item, row.Address = "overlay", region, k.local, k.protocol, k.protocol, k.address
		row.Peer = strings.Join(row.owners, ",")
		if row.seen {
			continue
		}
		sw := byName[k.local]
		if sw == nil || k.protocol == "bgp" && !sw.Has(device.DimBGP) || k.protocol == "nve" && !sw.Has(device.DimNVEPeers) {
			row.Status, row.Reason = "unknown", k.protocol+"_unavailable"
		} else {
			row.Status, row.Reason = "fail", "missing_peer"
		}
	}
	return table.withReverse(out)
}

func (table sessionTable) withReverse(out []Inspection) []Inspection {
	// Never feed the derived one-way verdict back into another row. Multiple
	// vPC owners are evaluated independently at their shared VTEP address.
	for k, p := range table {
		row := p.Inspection
		if row.Status == "ok" {
			for _, name := range p.owners {
				reverse := table[sessionKey{name, k.protocol, p.reverse}]
				if reverse == nil || reverse.Status == "unknown" {
					row.Status, row.Reason = "unknown", "reverse_unavailable"
				} else if reverse.Status == "fail" {
					row.Status, row.Reason = "fail", reverseReason(reverse.Reason)
					break
				}
			}
		}
		out = append(out, row)
	}
	return out
}

// A working session can still violate its advertised policy. Only an
// absent or down reverse neighbor establishes asymmetric connectivity.
func reverseReason(reason string) string {
	switch reason {
	case "missing_peer", "not_established", "nve_down":
		return "one_way"
	default:
		return "reverse_" + reason
	}
}

type sessionTable map[sessionKey]*peerSession

func (table sessionTable) add(k sessionKey, good bool, why, actual string) {
	row := table[k]
	if row == nil {
		row = &peerSession{}
		table[k] = row
	}
	if row.seen {
		row.Status, row.Reason = "fail", "conflicting_rows"
		return
	}
	row.Actual, row.seen = actual, true
	switch {
	case !good:
		row.Status, row.Reason = "fail", why
	case row.owners == nil:
		row.Status = "observed"
	default:
		row.Status = "ok"
	}
}

func (table sessionTable) read(r *fabric.Region, sw *device.Switch) {
	if sw.Has(device.DimBGP) {
		for _, n := range sw.State.BGP.Neighbors {
			k := sessionKey{sw.Name, "bgp", n.Address}
			why, state := "", n.State
			switch {
			case !n.Established:
				why = "not_established"
			case r != nil && table[k] != nil && n.AS != r.Fabric.ASN:
				why = "wrong_asn"
			case n.RequiresPrefixes(sw.Role) && n.Prefixes == 0:
				why = "no_prefixes"
			}
			if n.Established {
				state = "Established"
			}
			table.add(k, why == "", why, fmt.Sprintf("%s AS %d, prefixes %d", state, n.AS, n.Prefixes))
		}
	}
	if sw.Has(device.DimNVEPeers) {
		for _, n := range sw.State.NVEPeers {
			table.add(sessionKey{sw.Name, "nve", n.Peer}, n.Up, "nve_down", cmp.Or(n.State, fmt.Sprint(n.Up)))
		}
	}
}

func expectSession(want string, owners []string, reverse string) *peerSession {
	p := &peerSession{owners: owners, reverse: reverse}
	p.Expected = want
	return p
}

func expectedSessions(r *fabric.Region, table map[sessionKey]*peerSession) {
	owners := map[string][]string{}
	vtep := map[string]string{}
	byVNI := map[fabric.VNI][]string{}
	for _, s := range r.VTEPs() {
		for _, spine := range r.ByRole(fabric.RoleSpine) {
			if !s.RouterID.IsValid() || !spine.RouterID.IsValid() {
				continue
			}
			want := fmt.Sprintf("Established AS %d", r.Fabric.ASN)
			table[sessionKey{s.Name, "bgp", spine.RouterID.String()}] = expectSession(want, []string{spine.Name}, s.RouterID.String())
			table[sessionKey{spine.Name, "bgp", s.RouterID.String()}] = expectSession(want, []string{s.Name}, spine.RouterID.String())
		}
		a := s.VTEP
		if pair, ok := r.Pair(s.Name); ok {
			a = pair.AnycastVTEP
		}
		if !a.IsValid() {
			continue
		}
		vtep[s.Name] = a.String()
		owners[a.String()] = append(owners[a.String()], s.Name)
		for vni := range plan.Compile(r, s).Members {
			byVNI[vni] = append(byVNI[vni], s.Name)
		}
	}
	for _, names := range owners {
		slices.Sort(names)
	}
	// Require NVE adjacencies only for members sharing a declared service.
	for _, names := range byVNI {
		for _, name := range names {
			for _, other := range names {
				if vtep[name] == vtep[other] {
					continue
				}
				k := sessionKey{name, "nve", vtep[other]}
				if table[k] == nil {
					table[k] = expectSession("Up", owners[vtep[other]], vtep[name])
				}
			}
		}
	}
}
