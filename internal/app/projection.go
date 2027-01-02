package app

import (
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

var interfaceName = regexp.MustCompile(`^(?:Ethernet[0-9]+(?:/[0-9]+){1,2}|(?:port-channel|Vlan|loopback|mgmt|nve)[0-9]+)$`)

func (w *indexWriter) port(ctx context.Context, d evidence.Dimension, name string) string {
	name, k := device.CanonicalInterface(name)
	kind := "interface"
	if k == device.KindPortChannel {
		kind = "port_channel"
	}
	perm := ""
	if !interfaceName.MatchString(name) {
		perm = "private"
	}
	return w.object(ctx, d, kind, name, perm, scopeKey{})
}

func (w *indexWriter) control(ctx context.Context, root string, sw *device.Switch, scope func(fabric.VLAN) scopeKey) {
	st := &sw.State
	for _, v := range st.NVEVNIs {
		if !v.VNI.Valid() {
			continue
		}
		sc := scopeKey{vni: int(v.VNI)}
		kind := "l3_vni"
		if v.Layer == "L2" && v.Unconfigured {
			kind = "l2_vni"
		} else if v.Layer == "L2" {
			vlan, err := fabric.ParseVLAN(v.Domain)
			if err != nil {
				continue
			}
			sc = scope(vlan)
			sc.vni = int(v.VNI)
			kind = "l2_vni"
		} else if v.Layer == "L3" && v.Domain != "" {
			sc.vrf = v.Domain
		} else {
			continue
		}
		const d = device.DimNVEVNIs
		obj := w.object(ctx, d, kind, "", "", sc)
		w.edge(ctx, d, obj, "placed_on", root)
		w.fact(ctx, d, obj, "up", v.Up, "")
		if v.Unconfigured {
			w.fact(ctx, d, obj, "vlan_configured", false, "")
		}
		if v.State == "Up" || v.State == "Down" {
			w.evaluate(ctx, d, obj, string(check.RuleNVEVNIDown), v.Up)
		}
	}
	for _, n := range st.NVEPeers {
		const d = device.DimNVEPeers
		ip, err := netip.ParseAddr(n.Peer)
		if err != nil || ip.Zone() != "" {
			continue
		}
		peer := w.object(ctx, d, "nve_peer", ip.String(), "ip", scopeKey{})
		w.edge(ctx, d, root, "peers_with", peer)
		w.fact(ctx, d, peer, "up", n.Up, "")
		if n.State == "Up" || n.State == "Down" {
			w.evaluate(ctx, d, peer, string(check.RuleNVEPeerDown), n.Up)
		}
	}
	w.routing(ctx, sw, root)
	w.configRules(ctx, sw, root)
}

func (w *indexWriter) routing(ctx context.Context, sw *device.Switch, root string) {
	st := &sw.State
	for _, n := range st.BGP.Neighbors {
		const d = device.DimBGP
		ip, err := netip.ParseAddr(n.Address)
		if err != nil || ip.Zone() != "" || n.AS == 0 {
			continue
		}
		peer := w.object(ctx, d, "bgp_peer", ip.String(), "ip", scopeKey{})
		w.edge(ctx, d, root, "peers_with", peer)
		w.fact(ctx, d, peer, "established", n.Established, "")
		w.fact(ctx, d, peer, "asn", uint32(n.AS), "")
		if n.Established {
			w.fact(ctx, d, peer, "prefixes", n.Prefixes, "")
			if n.RequiresPrefixes(sw.Role) {
				w.evaluate(ctx, d, peer, string(check.RuleBGPNoPrefixes), n.Prefixes > 0)
			}
		}
		w.evaluate(ctx, d, peer, string(check.RuleBGPSessionDown), n.Established)
	}
	for _, n := range st.OSPF {
		const d = device.DimOSPF
		peer := w.object(ctx, d, "ospf_adjacency", n.Key(), "private", scopeKey{vrf: n.VRF})
		w.edge(ctx, d, w.port(ctx, d, n.Interface), "peers_with", peer)
		w.fact(ctx, d, peer, "full", n.Full, "")
		if a, err := netip.ParseAddr(n.Address); err == nil {
			w.fact(ctx, d, peer, "ip", a.String(), "ip")
		}
		w.evaluate(ctx, d, peer, string(check.RuleOSPFNotFull), n.Full)
	}

}

// The archived configuration catalog is immutable, uses only built-in
// defaults and is shared by all workers. Runtime and scale rules have
// per-object projections of their own.
var configEngine = sync.OnceValues(func() (*assess.Engine[*device.Switch], error) {
	var selected []assess.Rule[*device.Switch]
	for _, rule := range check.SwitchRules() {
		if ruleCatalog[string(rule.Meta().ID)].kind == "switch" {
			selected = append(selected, rule)
		}
	}
	catalog, err := assess.NewCatalog(selected...)
	if err != nil {
		return nil, err
	}
	return assess.NewEngine(catalog, assess.Policy{}, assess.Options{Partial: true})
})

func (w *indexWriter) configRules(ctx context.Context, sw *device.Switch, root string) {
	if !sw.Configured() || w.err != nil {
		return
	}
	engine, err := configEngine()
	if err != nil {
		w.err = err
		return
	}
	result, err := engine.Run(ctx, sw, sw.Coverage)
	if err != nil {
		w.err = err
		return
	}
	for _, r := range result.Rules {
		if r.State == assess.RuleRan {
			w.evaluate(ctx, device.DimConfig, root, string(r.Rule), r.Findings == 0)
		}
	}
	scale := capacity.Compute("", nil, []*device.Switch{sw}, capacity.DefaultLimits()).Switches[0]
	w.scale(ctx, root, "vlans", scale.VLANs)
	w.scale(ctx, root, "port_channels", scale.PortChannels)
	portID := w.scale(ctx, root, "ports", scale.Ports)
	w.portUsage(ctx, portID, scale)
	w.scale(ctx, root, "macs", scale.MACs)
	if sw.Role.VTEP() {
		w.scale(ctx, root, "nve_peers", scale.NVEPeers)
	}
}

func (w *indexWriter) scaleEvidence(name string) []evidence.Dimension {
	dims := check.ScaleEvidence(name)
	if _, ok := w.refs[device.DimLLDP]; name == "ports" && ok {
		if _, both := w.refs[device.DimCDP]; both {
			return append(dims, device.DimLLDP)
		}
		dims[slices.Index(dims, device.DimCDP)] = device.DimLLDP
	}
	return dims
}

func (w *indexWriter) scale(ctx context.Context, root, name string, usage capacity.Usage) string {
	const cfg = device.DimConfig
	obj := w.object(ctx, cfg, "capacity", name, "", scopeKey{})
	w.edge(ctx, cfg, obj, "placed_on", root)
	w.fact(ctx, cfg, obj, "resource", name, "")
	w.fact(ctx, cfg, obj, "total", usage.Total, "")
	known := usage.Total > 0 && usage.Used >= 0 && w.refs[cfg].quality == "complete"
	var proofs []assess.Proof
	for _, dim := range w.scaleEvidence(name) {
		p := w.refs[dim]
		known = known && p.quality == "complete"
		proofs = append(proofs, assess.Proof{Dimension: string(dim), Quality: p.quality, ObservationID: p.id, ObservedAt: p.at})
	}
	verdict := "unknown"
	if known {
		verdict = "pass"
		if usage.AtLeast(check.DefaultCapacityPercent) {
			verdict = "fail"
		}
		w.fact(ctx, cfg, obj, "used", usage.Used, "")
	}
	w.record(ctx, cfg, obj, string(check.RuleSwitchScale), verdict, proofs...)
	return obj
}

// Reservations consume allocatable capacity without proving link activity.
// Never present missing interface or neighbor evidence as a zero count.
func (w *indexWriter) portUsage(ctx context.Context, obj string, s capacity.Switch) {
	const cfg = device.DimConfig
	if w.refs[cfg].quality != "complete" {
		return
	}
	w.fact(ctx, cfg, obj, "utilization_basis", "up_plus_reserved", "")
	for _, dim := range w.scaleEvidence("ports") {
		if w.refs[dim].quality != "complete" {
			return
		}
	}
	w.fact(ctx, cfg, obj, "ports_up", s.PortsUp, "")
	w.fact(ctx, cfg, obj, "ports_reserved", s.PortsReserved, "")
	w.fact(ctx, cfg, obj, "ports_idle", s.PortsIdle, "")
	w.fact(ctx, cfg, obj, "ports_unknown", s.PortsUnknown, "")
}

func (w *indexWriter) access(ctx context.Context, root string, sw *device.Switch, scope func(fabric.VLAN) scopeKey) {
	st := &sw.State
	for _, i := range st.Interfaces {
		const d = device.DimInterfaces
		obj := w.port(ctx, d, i.Name)
		w.fact(ctx, d, obj, "up", i.Up, "")
		w.edge(ctx, d, obj, "placed_on", root)
	}
	w.aggregates(ctx, st.PortChannels)
	if v := st.VPC; v != nil && v.DomainID > 0 {
		w.vpc(ctx, root, sw.Config, v)
	}
	for _, n := range st.LLDP {
		const d = device.DimLLDP
		if n.SystemName != "" {
			w.edge(ctx, d, w.port(ctx, d, n.LocalPort), "peers_with", w.object(ctx, d, "neighbor", n.SystemName, "hostname", scopeKey{}))
		}
	}
	for _, n := range st.Neighbors {
		const d = device.DimCDP
		w.edge(ctx, d, w.port(ctx, d, n.LocalPort), "peers_with", w.object(ctx, d, "neighbor", n.DeviceID, "hostname", scopeKey{}))
	}
	for _, m := range st.MACs {
		if ctx.Err() != nil {
			w.err = ctx.Err()
			return
		}
		if !observation.EndpointEntry(m) {
			continue
		}
		const d = device.DimMACs
		mac, err := fabric.ParseMAC(string(m.MAC))
		if err != nil {
			continue
		}
		ep := w.object(ctx, d, "endpoint", string(mac), "mac", scope(m.VLAN))
		switch {
		case m.RemoteVTEP != "":
			w.edge(ctx, d, ep, "next_hop", w.object(ctx, d, "vtep", m.RemoteVTEP, "ip", scopeKey{}))
		case m.PeerLearned:
			w.edge(ctx, d, ep, "peer_learned_on", w.port(ctx, d, m.Port))
		case m.Port != "":
			w.edge(ctx, d, ep, "attached_to", w.port(ctx, d, m.Port))
		}
	}
	for _, r := range st.L2Routes {
		route := w.route(ctx, device.DimL2Routes, r.Topology, r.MAC, "", r.NextHops, r.Sequence, scope)
		if route != "" {
			w.evaluate(ctx, device.DimL2Routes, route, string(check.RuleDuplicateMAC), !r.Duplicate())
		}
	}
	for _, r := range st.MACIPs {
		w.route(ctx, device.DimMACIPs, r.Topology, r.MAC, r.IP, r.NextHops, r.Sequence, scope)
	}
}

func (w *indexWriter) route(ctx context.Context, d evidence.Dimension, topology string, mac fabric.MAC, ip string, hops []string, seq int, scope func(fabric.VLAN) scopeKey) string {
	vlan, err := fabric.ParseVLAN(topology)
	if err != nil {
		return ""
	}
	address, err := fabric.ParseMAC(string(mac))
	if err != nil {
		return ""
	}
	sc := scope(vlan)
	ep := w.object(ctx, d, "endpoint", string(address), "mac", sc)
	route := w.object(ctx, d, "evpn_route", strings.Join([]string{string(address), ip}, "/"), "private", sc)
	w.edge(ctx, d, route, "advertises", ep)
	w.fact(ctx, d, route, "sequence", seq, "")
	if a, err := netip.ParseAddr(ip); err == nil && a.Zone() == "" {
		binding := w.object(ctx, d, "ip_binding", a.String(), "ip", sc)
		w.edge(ctx, d, binding, "mapped_to", ep)
		w.edge(ctx, d, route, "advertises", binding)
	}
	for _, h := range hops {
		if a, err := netip.ParseAddr(h); err == nil && a.Zone() == "" {
			w.edge(ctx, d, route, "next_hop", w.object(ctx, d, "vtep", a.String(), "ip", scopeKey{}))
		}
	}
	return route
}

func (w *indexWriter) vpc(ctx context.Context, root string, cfg *device.Config, v *device.VPCStatus) {
	const d = device.DimVPC
	name := strconv.Itoa(v.DomainID)
	domain := w.object(ctx, d, "vpc_domain", name, "", scopeKey{})
	w.edge(ctx, d, root, "participates_in", domain)
	w.fact(ctx, d, domain, "peer_ok", v.PeerOK, "")
	w.fact(ctx, d, domain, "keepalive_ok", v.KeepaliveOK, "")
	w.fact(ctx, d, domain, "virtual_peer_link", v.VirtualPeerLink, "")
	w.fact(ctx, d, domain, "consistent", v.ConsistencyOK && v.PerVLANConsistent && v.Type2Consistent, "")
	w.fact(ctx, d, domain, "per_vlan_consistent", v.PerVLANConsistent, "")
	w.fact(ctx, d, domain, "type2_consistent", v.Type2Consistent, "")
	health := v.DomainHealth(cfg)
	bound := v.MemberBindingHealth(cfg) == device.VPCReady
	if health == device.VPCUnknown || health == device.VPCReady && !bound {
		w.record(ctx, d, domain, string(check.RuleVPCUnhealthy), "unknown")
	} else {
		w.evaluate(ctx, d, domain, string(check.RuleVPCUnhealthy), health == device.VPCReady)
	}
	active := func(id, raw string) {
		if ids, ok := device.ActiveVLANs(raw); ok {
			w.fact(ctx, d, id, "active_vlans", ids.Compact(), "")
		}
	}
	for _, p := range v.PeerLinks {
		link := w.port(ctx, d, p.Port)
		w.edge(ctx, d, link, "peer_link", domain)
		w.fact(ctx, d, link, "up", p.Up, "")
		active(link, p.VLANs)
	}
	for _, m := range v.Members {
		// A port-channel reused under another domain or member number
		// cannot attest recovery of the earlier attachment.
		port, _ := device.CanonicalInterface(m.Port)
		id := name + "/" + strconv.Itoa(m.ID) + "/" + port
		member := w.object(ctx, d, "vpc_member", id, "private", scopeKey{})
		w.edge(ctx, d, member, "placed_on", w.port(ctx, d, port))
		w.edge(ctx, d, member, "participates_in", domain)
		w.fact(ctx, d, member, "member_id", m.ID, "")
		w.fact(ctx, d, member, "up", m.Up, "")
		w.fact(ctx, d, member, "via_peer", m.ViaPeer, "")
		w.fact(ctx, d, member, "consistency_applicable", !m.ConsistencyNA, "")
		if !m.ConsistencyNA {
			w.fact(ctx, d, member, "consistent", m.Consistent, "")
		}
		active(member, m.VLANs)
		// A change between fault and peer forwarding cannot close either
		// incident. Record positive evidence only on a healthy local leg.
		switch {
		case m.Forwarding() && !bound:
			// Runtime alone cannot prove recovery of a configured attachment.
			w.record(ctx, d, member, string(check.RuleVPCMemberDegraded), "unknown")
			w.record(ctx, d, member, string(check.RuleVPCMemberUnhealthy), "unknown")
		case m.Forwarding():
			w.evaluate(ctx, d, member, string(check.RuleVPCMemberDegraded), true)
			w.evaluate(ctx, d, member, string(check.RuleVPCMemberUnhealthy), true)
		case m.Degraded():
			w.evaluate(ctx, d, member, string(check.RuleVPCMemberDegraded), false)
		default:
			w.evaluate(ctx, d, member, string(check.RuleVPCMemberUnhealthy), false)
		}
	}
}

// Keep physical ports as topology nodes, but assess each membership as a
// separate object. Being bundled elsewhere does not restore the old link.
func (w *indexWriter) aggregates(ctx context.Context, pcs []device.PortChannel) {
	const d = device.DimPortChannels
	for _, p := range pcs {
		pc := w.port(ctx, d, p.Name)
		w.fact(ctx, d, pc, "up", p.Up, "")
		bundle, _ := device.CanonicalInterface(p.Name)
		for _, m := range p.Members {
			physical := w.port(ctx, d, m.Port)
			w.edge(ctx, d, physical, "member_of", pc)
			port, _ := device.CanonicalInterface(m.Port)
			membership := w.object(ctx, d, "port_channel_member", bundle+"/"+port, "private", scopeKey{})
			w.edge(ctx, d, membership, "placed_on", physical)
			w.edge(ctx, d, membership, "member_of", pc)
			w.fact(ctx, d, membership, "bundled", m.Bundled, "")
			if p.Up {
				w.evaluate(ctx, d, membership, string(check.RulePortChannelDown), m.Bundled)
			}
		}
	}
}

func capacityDimensions(subject ObjectRef) []evidence.Dimension {
	if subject.Kind != "capacity" {
		return nil
	}
	dims := check.ScaleEvidence(subject.Name)
	if subject.Name == "ports" {
		return append(dims, device.DimLLDP)
	}
	return dims
}
