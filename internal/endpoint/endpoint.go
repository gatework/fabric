package endpoint

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// Location is one place a host is seen.
type Location struct {
	VRF      string   `json:"vrf,omitempty"`
	Conflict bool     `json:"conflict,omitempty"`
	Bundle   string   `json:"bundle,omitempty"`
	Members  []string `json:"members,omitempty"`
	// Source identifies the original table. An FDB row alone cannot establish an EVPN route.
	Source     evidence.Dimension `json:"source"`
	PortSource evidence.Dimension `json:"port_source,omitempty"`
	Region     string             `json:"region"`
	Switch     string             `json:"switch"`
	VLAN       fabric.VLAN        `json:"vlan,omitempty"`
	VNI        fabric.VNI         `json:"vni,omitempty"`
	MAC        fabric.MAC         `json:"mac"`
	IP         string             `json:"ip,omitempty"`
	// Local is set where the host is attached; Port is then its port.
	Local bool   `json:"local"`
	Port  string `json:"port,omitempty"`
	// PeerLearned records a MAC learned through the vPC peer link.
	PeerLearned bool `json:"peer_learned,omitempty"`
	// VTEP and Owners name the remote VTEP and the switches behind it.
	VTEP     string   `json:"vtep,omitempty"`
	Owners   []string `json:"owners,omitempty"`
	Producer string   `json:"producer,omitempty"`
	Sequence int      `json:"sequence"`
	Flags    string   `json:"flags,omitempty"`
}

// Region is the evidence of one region.
type Region struct {
	// Domains supplies reconciled VLAN, VNI and VRF evidence by switch.
	Domains  map[*device.Switch]map[fabric.VLAN]device.BridgeDomain
	Name     string
	Switches []*device.Switch
	// Peers maps each vPC member to its peer.
	Peers map[string]string
	// ExpectedDomains applies when the pair came from a declared inventory.
	ExpectedDomains map[string]int
}

type regionVTEP struct{ region, address string }
type regionSwitch struct{ region, name string }

// Index locates hosts across regions.
type Index struct {
	preserve   bool
	byMAC      map[fabric.MAC][]Location
	byLocal    map[string][]Location
	byIP       map[string][]fabric.MAC
	owners     map[regionVTEP][]string
	peers      map[regionSwitch]string
	legs       map[legKey]legProof
	missingMAC []regionSwitch
	missingIP  []regionSwitch
	claims     ipClaims
}

// Build indexes every switch whose tables were collected.
func Build(regions []Region) *Index {
	return build(regions, false)
}

func build(regions []Region, preserve bool) *Index {
	x := &Index{preserve: preserve, byMAC: map[fabric.MAC][]Location{}, byLocal: map[string][]Location{}, byIP: map[string][]fabric.MAC{}, owners: map[regionVTEP][]string{}, peers: map[regionSwitch]string{}, claims: ipClaims{}}
	x.legs = make(map[legKey]legProof)
	for _, r := range regions {
		x.indexOwners(r)
	}
	for _, r := range regions {
		for _, sw := range r.Switches {
			x.add(r, sw)
			key := regionSwitch{r.Name, sw.Name}
			if !sw.Has(device.DimMACs) || !sw.Has(device.DimL2Routes) || !sw.Has(device.DimMACIPs) {
				x.missingMAC = append(x.missingMAC, key)
			}
			if !sw.Has(device.DimMACIPs) {
				x.missingIP = append(x.missingIP, key)
			}
		}
	}
	for _, locs := range x.byMAC {
		for _, l := range locs {
			if l.Local {
				x.byLocal[l.Switch] = append(x.byLocal[l.Switch], l)
			}
		}
	}
	for ip, macs := range x.byIP {
		slices.Sort(macs)
		x.byIP[ip] = slices.Compact(macs)
	}
	return x
}

func appendOnce(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

func vniOf(cfg *device.Config, topology string) (fabric.VLAN, fabric.VNI) {
	v, err := fabric.ParseVLAN(topology)
	if err != nil {
		return 0, 0
	}
	if cfg == nil {
		return v, 0
	}
	return v, cfg.VLANs[v].VNI
}

type vlanMAC struct {
	vlan fabric.VLAN
	mac  fabric.MAC
}

type observedPort struct {
	name   string
	source evidence.Dimension
}

// localPorts indexes physical observations in each forwarding VLAN.
func localPorts(sw *device.Switch) map[vlanMAC]observedPort {
	out := map[vlanMAC]observedPort{}
	add := func(key vlanMAC, port string, source evidence.Dimension) {
		name, kind := device.CanonicalInterface(port)
		if kind != device.KindEthernet && kind != device.KindPortChannel {
			return
		}
		if old, ok := out[key]; ok {
			if old.name != name {
				out[key] = observedPort{}
				return
			}
			if sw.Has(old.source) {
				return
			}
		}
		out[key] = observedPort{name: name, source: source}
	}
	for _, e := range sw.State.MACs {
		if !e.PeerLearned && e.RemoteVTEP == "" && e.Port != "" && !strings.Contains(e.Port, " ") {
			add(vlanMAC{e.VLAN, e.MAC}, e.Port, device.DimMACs)
		}
	}
	for _, e := range sw.State.L2Routes {
		if e.Producer == "Local" {
			vlan, _ := vniOf(sw.Config, e.Topology)
			for _, hop := range e.NextHops {
				add(vlanMAC{vlan, e.MAC}, hop, device.DimL2Routes)
			}
		}
	}
	return out
}

// Result answers one query.
type Result struct {
	Status    string       `json:"status"`
	Query     string       `json:"query"`
	MACs      []fabric.MAC `json:"macs"`
	Attached  []Location   `json:"attached"`
	Remote    []Location   `json:"remote"`
	Anomalies []string     `json:"anomalies,omitempty"`
	Missing   []string     `json:"missing,omitempty"`
}

// Lookup finds a MAC (any common notation) or an IP address.
func (x *Index) Lookup(query string) Result {
	return x.LookupScoped(query, Scope{})
}

// Scope narrows both the address binding and the forwarding records used for it.
type Scope struct {
	Region, VRF string
	VLAN        fabric.VLAN
	VNI         fabric.VNI
}

func (s Scope) matches(l Location) bool {
	return (s.Region == "" || s.Region == l.Region) && (s.VRF == "" || s.VRF == l.VRF) && (s.VLAN == 0 || s.VLAN == l.VLAN) && (s.VNI == 0 || s.VNI == l.VNI)
}

// LookupScoped never combines MACs or next hops from distinct routing domains.
func (x *Index) LookupScoped(query string, scope Scope) Result {
	res := Result{Query: query}
	var missing []regionSwitch
	ip := ""
	if mac, err := fabric.ParseMAC(query); err == nil {
		res.MACs = []fabric.MAC{mac}
		missing = x.missingMAC
	} else if a, err := netip.ParseAddr(query); err == nil {
		ip = a.Unmap().String()
		res.MACs = slices.Clone(x.byIP[ip])
		missing = x.missingIP
	}
	for _, key := range missing {
		if scope.Region == "" || key.region == scope.Region {
			res.Missing = append(res.Missing, key.name)
		}
	}
	macs := res.MACs
	res.MACs = nil
	for _, m := range macs {
		locs := x.byMAC[m]
		domains := ipSegments(locs, ip, scope)
		for _, l := range locs {
			if !scope.matches(l) || ip != "" && l.IP != ip && (l.IP != "" || !domains[l.segment()]) {
				continue
			}
			if len(res.MACs) == 0 || res.MACs[len(res.MACs)-1] != m {
				res.MACs = append(res.MACs, m)
			}
			l.Members = slices.Clone(l.Members)
			l.Owners = slices.Clone(l.Owners)
			if l.Local {
				res.Attached = append(res.Attached, l)
			} else {
				res.Remote = append(res.Remote, l)
			}
		}
	}
	sortLocations(res.Attached)
	sortLocations(res.Remote)
	res.Anomalies = x.anomalies(res, ip)
	res.Status = x.classify(res)
	return res
}

func ipSegments(locs []Location, ip string, scope Scope) map[segment]bool {
	if ip == "" {
		return nil
	}
	domains := map[segment]bool{}
	for _, l := range locs {
		if l.IP == ip && scope.matches(l) && !l.Conflict {
			domains[l.segment()] = true
		}
	}
	return domains
}

type segment struct {
	vrf    string
	region string
	vni    fabric.VNI
	vlan   fabric.VLAN
}

func (l Location) segment() segment {
	if l.VNI != 0 {
		return segment{vrf: l.VRF, region: l.Region, vni: l.VNI}
	}
	return segment{vrf: l.VRF, region: l.Region, vlan: l.VLAN}
}

func sortLocations(ls []Location) {
	slices.SortFunc(ls, func(a, b Location) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Switch, b.Switch), cmp.Compare(a.MAC, b.MAC), cmp.Compare(a.VLAN, b.VLAN), device.ComparePorts(a.Port, b.Port), cmp.Compare(a.IP, b.IP), cmp.Compare(a.VTEP, b.VTEP), cmp.Compare(a.Source, b.Source))
	})
}

func joinMACs(ms []fabric.MAC) string {
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = string(m)
	}
	return strings.Join(parts, "、")
}

// DuplicateIPs lists IPs announced with more than one MAC.
func (x *Index) DuplicateIPs() map[string][]fabric.MAC { return x.claims.duplicates() }

// Count returns the number of distinct MACs and IPs indexed.
func (x *Index) Count() (macs, ips int) { return len(x.byMAC), len(x.byIP) }

// AttachedOn returns the MACs attached locally on the switch in vlan, or
// on any VLAN when vlan is zero; port, when set, limits to that port.
func (x *Index) AttachedOn(sw string, vlan fabric.VLAN, port string) int {
	if port != "" {
		port, _ = device.CanonicalInterface(port)
	}
	seen := map[fabric.MAC]bool{}
	for _, l := range x.byLocal[sw] {
		if (vlan == 0 || l.VLAN == vlan) && (port == "" || l.Port == port) {
			seen[l.MAC] = true
		}
	}
	return len(seen)
}

func (x *Index) classify(res Result) string {
	domains := map[segment]bool{}
	switches := map[string]string{}
	for _, rows := range [][]Location{res.Attached, res.Remote} {
		for _, l := range rows {
			if l.Conflict {
				return "conflict"
			}
			domains[l.segment()] = true
			if l.Local {
				port := cmp.Or(l.Bundle, l.Port)
				if was := switches[l.Switch]; was != "" && port != "" && was != port {
					return "conflict"
				}
				switches[l.Switch] = cmp.Or(port, switches[l.Switch])
			}
		}
	}
	switch {
	case len(domains) > 1:
		return "ambiguous"
	case len(res.MACs) > 1 || len(res.Anomalies) > 0:
		return "conflict"
	case len(switches) > 1:
		return x.dualHoming(res.Attached, switches)
	case len(switches) == 1:
		return "local"
	case len(res.Remote) > 0:
		return "remote_only"
	case len(res.Missing) > 0:
		return "incomplete"
	default:
		return "not_found"
	}
}

func (x *Index) indexOwners(r Region) {

	for sw, peer := range r.Peers {
		x.peers[regionSwitch{r.Name, sw}] = peer
	}
	for _, sw := range r.Switches {
		if sw.Config == nil {
			continue
		}
		if a, ok := sw.Config.VTEPAddress(); ok {
			x.owners[regionVTEP{r.Name, a.String()}] = append(x.owners[regionVTEP{r.Name, a.String()}], sw.Name)
		}
		if a, ok := sw.Config.PIPAddress(); ok && a.String() != "" {
			x.owners[regionVTEP{r.Name, a.String()}] = appendOnce(x.owners[regionVTEP{r.Name, a.String()}], sw.Name)
		}
	}
}

func (x *Index) add(r Region, sw *device.Switch) {
	region := r.Name
	record := x.recorder(sw, r)
	ports := localPorts(sw)
	peers := map[vlanMAC]bool{}
	for _, e := range sw.State.MACs {
		if e.PeerLearned && e.VLAN.Valid() {
			peers[vlanMAC{e.VLAN, e.MAC}] = true
		}
	}
	route := func(loc Location, hops []string) {
		if len(hops) == 0 {
			hops = []string{""}
		}
		for _, hop := range hops {
			row := loc
			x.place(&row, hop)
			if row.Local && row.Port == "" && row.VLAN.Valid() {
				key := vlanMAC{row.VLAN, row.MAC}
				port := ports[key]
				row.Port, row.PortSource = port.name, port.source
				if port.name == "" && peers[key] {
					row.Local, row.PortSource = false, device.DimMACs
					x.markPeer(&row)
				}
			}
			// Distinct remote tables are independent routing evidence.
			record(row, !row.Local || row.IP != "")
		}
	}
	for _, e := range sw.State.MACIPs {
		vlan, vni := vniOf(sw.Config, e.Topology)
		route(Location{Source: device.DimMACIPs, Region: region, Switch: sw.Name, VLAN: vlan, VNI: vni, MAC: e.MAC, IP: e.IP,
			Producer: e.Producer, Sequence: e.Sequence, Flags: e.Flags}, e.NextHops)
		x.byIP[e.IP] = append(x.byIP[e.IP], e.MAC)
		x.claims.add(sw, region, e)
	}
	for _, e := range sw.State.L2Routes {
		vlan, vni := vniOf(sw.Config, e.Topology)
		route(Location{Source: device.DimL2Routes, Region: region, Switch: sw.Name, VLAN: vlan, VNI: vni, MAC: e.MAC,
			Producer: e.Producer, Sequence: e.Sequence, Flags: e.Flags}, e.NextHops)
	}
	for _, e := range sw.State.MACs {
		if loc, ok := x.fdbLocation(region, sw, e); ok {
			record(loc, false)
		}
	}
}

func (x *Index) recorder(sw *device.Switch, r Region) func(Location, bool) {
	type placement struct {
		vlanMAC
		local      bool
		port, vtep string
	}
	seen := map[placement]bool{}
	// A large FDB often repeats a handful of physical ports. Resolve their
	// bundle evidence once per switch and keep the shared slices immutable.
	type membership struct {
		bundle   string
		members  []string
		conflict bool
	}
	memberships := map[string]membership{}
	return func(loc Location, retain bool) {
		if d, ok := r.Domains[sw][loc.VLAN]; ok {
			loc.VNI, loc.VRF, loc.Conflict = d.VNI, d.VRF, d.Conflict
		} else if sw.Config != nil && sw.Configured() {
			if svi, ok := sw.Config.Interfaces[loc.VLAN.SVI()]; ok {
				loc.VRF = cmp.Or(svi.VRF, "default")
			}
		}
		if loc.Local && loc.Port != "" && sw.Has(device.DimPortChannels) {
			m, known := memberships[loc.Port]
			if !known {
				m.bundle, m.members, m.conflict = device.ActiveBundle(loc.Port, sw.State.PortChannels)
				memberships[loc.Port] = m
			}
			loc.Bundle, loc.Members, loc.Conflict = m.bundle, m.members, loc.Conflict || m.conflict
		}
		if !x.preserve && loc.Local && r.Peers[sw.Name] != "" {
			x.recordLeg(sw, loc, r.ExpectedDomains[sw.Name])
		}
		k := placement{vlanMAC{loc.VLAN, loc.MAC}, loc.Local, loc.Port, loc.VTEP}
		// A partial table must not hide a corroborating complete local FDB.
		complete := sw.Has(loc.Source) && (loc.PortSource == "" || sw.Has(loc.PortSource))
		prev, ok := seen[k]
		if !x.preserve && !retain && ok && (prev || !complete) {
			return
		}
		x.byMAC[loc.MAC] = append(x.byMAC[loc.MAC], loc)
		seen[k] = prev || complete
	}
}

func (x *Index) fdbLocation(region string, sw *device.Switch, e device.MACEntry) (Location, bool) {
	if e.VLAN == 0 && !x.preserve {
		return Location{}, false
	}
	loc := Location{Source: device.DimMACs, Region: region, Switch: sw.Name, VLAN: e.VLAN, MAC: e.MAC, Producer: "mac-table"}
	if sw.Config != nil {
		loc.VNI = sw.Config.VLANs[e.VLAN].VNI
	}
	switch {
	case e.RemoteVTEP != "":
		loc.VTEP, loc.Owners = e.RemoteVTEP, x.owners[regionVTEP{region, e.RemoteVTEP}]
	case e.PeerLearned:
		x.markPeer(&loc)
	default:
		port, kind := device.CanonicalInterface(e.Port)
		if kind != device.KindEthernet && kind != device.KindPortChannel {
			return Location{}, false
		}
		loc.Local, loc.Port = true, port
	}
	return loc, true
}

func (x *Index) markPeer(loc *Location) {
	loc.PeerLearned = true
	if peer := x.peers[regionSwitch{loc.Region, loc.Switch}]; peer != "" {
		loc.Owners = []string{peer}
	}
}

// place marks a route local (attached here) or remote (behind a VTEP).
func (x *Index) place(loc *Location, hop string) {
	if a, err := netip.ParseAddr(hop); err == nil {
		loc.VTEP = a.Unmap().String()
		loc.Owners = x.owners[regionVTEP{loc.Region, loc.VTEP}]
		return
	}
	switch {
	case strings.EqualFold(loc.Producer, "Local") || strings.EqualFold(loc.Producer, "HMM"):
		loc.Local = true
		if port, kind := device.CanonicalInterface(hop); kind == device.KindEthernet || kind == device.KindPortChannel {
			loc.Port = port
		}
	case hop != "":
		loc.VTEP, loc.Owners = hop, x.owners[regionVTEP{loc.Region, hop}]
	}
}

func (x *Index) anomalies(res Result, ip string) []string {
	var out []string
	if len(res.MACs) > 1 {
		if macs := x.claims.duplicates()[ip]; len(macs) > 1 {
			out = append(out, fmt.Sprintf("IP 对应 %d 个 MAC：%s", len(macs), joinMACs(macs)))
		}
	}
	type host struct {
		mac     fabric.MAC
		segment segment
	}
	sites := map[host]map[string]bool{}
	for _, l := range res.Attached {
		key := host{l.MAC, l.segment()}
		if sites[key] == nil {
			sites[key] = map[string]bool{}
		}
		site := l.Switch
		if peer := x.peers[regionSwitch{l.Region, l.Switch}]; peer != "" {
			site = min(l.Switch, peer) + "+" + max(l.Switch, peer)
		}
		sites[key][site] = true
	}
	for h, places := range sites {
		if len(places) > 1 {
			out = append(out, fmt.Sprintf("MAC %s 在非 vPC 对端的多台交换机本地学习：%s", h.mac, strings.Join(slices.Sorted(maps.Keys(places)), "、")))
		}
	}
	for _, ls := range [][]Location{res.Attached, res.Remote} {
		for _, l := range ls {
			if strings.Contains(l.Flags, "Dup") || strings.Contains(l.Flags, "PF") {
				out = append(out, fmt.Sprintf("MAC %s 在 %s 被 EVPN 标记为重复/冻结（%s）", l.MAC, l.Switch, l.Flags))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// A VRF scopes routed addresses. Without one, an address is visible within
// its bridge domain (a VNI can map to different local VLAN numbers).
type scopedIP struct {
	segment segment
	vrf     string
	ip      string
}

type ipClaims map[scopedIP][]fabric.MAC

func (claims ipClaims) add(sw *device.Switch, region string, route device.MACIPRoute) {
	if route.IP == "" {
		return
	}
	vlan, vni := vniOf(sw.Config, route.Topology)
	l := Location{Region: region, VLAN: vlan, VNI: vni}
	k := scopedIP{segment: l.segment(), ip: route.IP}
	if sw.Config != nil {
		if vrf := sw.Config.Interfaces["Vlan"+vlan.String()].VRF; vrf != "" {
			k.vrf = vrf
			k.segment = segment{region: region}
		}
	}
	if !slices.Contains(claims[k], route.MAC) {
		claims[k] = append(claims[k], route.MAC)
	}
}

func (claims ipClaims) duplicates() map[string][]fabric.MAC {
	out := map[string][]fabric.MAC{}
	for k, macs := range claims {
		if len(macs) > 1 {
			out[k.ip] = append(out[k.ip], macs...)
		}
	}
	for ip, macs := range out {
		slices.Sort(macs)
		out[ip] = slices.Compact(macs)
	}
	return out
}

// DuplicateIPs finds addresses claimed by different MACs in the same
// region and routing or bridging domain without building a location index.
func DuplicateIPs(switches []*device.Switch) map[string][]fabric.MAC {
	claims := ipClaims{}
	for _, sw := range switches {
		for _, e := range sw.State.MACIPs {
			claims.add(sw, sw.Region, e)
		}
	}
	return claims.duplicates()
}

// Observations retains each matching source row, including independent FDB
// and control-plane corroboration. Address queries select MAC-IP rows only.
func Observations(region Region, mac fabric.MAC, prefix netip.Prefix) []Location {
	x := build([]Region{region}, true)
	if mac != "" {
		rows := x.byMAC[mac]
		sortLocations(rows)
		return rows
	}
	var rows []Location
	for _, entries := range x.byMAC {
		for _, entry := range entries {
			if ip, err := netip.ParseAddr(entry.IP); err == nil && prefix.Contains(ip.Unmap()) {
				rows = append(rows, entry)
			}
		}
	}
	sortLocations(rows)
	return rows
}
