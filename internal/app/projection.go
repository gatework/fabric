package app

import (
	"context"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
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
		if v.Layer == "L2" {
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

func (w *indexWriter) configRules(ctx context.Context, sw *device.Switch, root string) {
	if !sw.Configured() || w.err != nil {
		return
	}
	a, err := check.NewAssessor(assess.Policy{}, nil)
	if err != nil {
		w.err = err
		return
	}
	// The original switch assessor owns configuration and capacity policy.
	// Runtime rules below retain their per-peer or per-binding identity.
	result, err := a.Switch(ctx, sw)
	if err != nil {
		w.err = err
		return
	}
	failed := map[assess.RuleID]bool{}
	for _, f := range result.Findings {
		failed[f.Rule] = true
	}
	ran := map[assess.RuleID]bool{}
	for _, r := range result.Rules {
		ran[r.Rule] = r.State == assess.RuleRan
	}
	for _, rule := range check.SwitchRules() {
		m := rule.Meta()
		if ruleCatalog[string(m.ID)].kind == "switch" && ran[m.ID] {
			w.evaluate(ctx, device.DimConfig, root, string(m.ID), !failed[m.ID])
		}
	}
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
	w.evaluate(ctx, d, domain, string(check.RuleVPCUnhealthy), v.ReadyForAccess(v.DomainID) && v.PeerLinkReady(cfg))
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
		w.fact(ctx, d, member, "consistent", m.Consistent, "")
		active(member, m.VLANs)
		w.evaluate(ctx, d, member, "fabric.vpc_member_unhealthy", m.Up && m.Consistent)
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
