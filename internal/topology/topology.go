package topology

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// State is a link's audit verdict.
type State uint8

// Link states.
const (
	StateUnknown State = iota
	StateOK
	StateMissing
	StateMiscabled
	StateUndeclared
)

// String returns the Chinese label.
func (s State) String() string {
	switch s {
	case StateOK:
		return "正常"
	case StateMissing:
		return "缺失"
	case StateMiscabled:
		return "错接"
	case StateUndeclared:
		return "未声明"
	case StateUnknown:
		return "未知"
	default:
		return "未知"
	}
}

// MarshalText encodes the label.
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Adjacency is one LLDP/CDP neighbor seen from a port.
type Adjacency struct {
	Switch     string `json:"switch"`
	Port       string `json:"port"`
	Neighbor   string `json:"neighbor"`
	RemotePort string `json:"remote_port"`
}

// LinkCheck is the verdict on one link.
type LinkCheck struct {
	A, B   fabric.LinkEnd `json:"-"`
	Name   string         `json:"link"`
	State  State          `json:"state"`
	Detail string         `json:"detail,omitempty"`
	// Mismatch lists attributes the two ends configure differently.
	Mismatch []string `json:"mismatch,omitempty"`
	// Ends are both ends as configured and reported: layer, address,
	// port state, speed and MTU.
	Ends [2]End `json:"ends"`
	// Layers verifies the link bottom up: port state, neighbor discovery, configuration
	// and OSPF adjacency.
	Layers []Probe `json:"layers"`
	// Diagnosis is set for a link that needs attention.
	Diagnosis *Diagnosis `json:"diagnosis,omitempty"`
}

// Audit is one region's cabling verdict.
type Audit struct {
	Discovery map[string]device.Discovery `json:"discovery,omitempty"`
	Region    string                      `json:"region"`
	Links     []LinkCheck                 `json:"links"`
	// An observation without intent has no expected links or redundancy verdict.
	Source       string   `json:"source,omitempty"`
	Expectations string   `json:"expectations,omitempty"`
	Observed     []string `json:"observed,omitempty"`
	// Unmeshed lists VTEP–spine pairs without any link.
	Unmeshed []string `json:"unmeshed,omitempty"`
	VTEPs    []string `json:"vteps"`
	Spines   []string `json:"spines"`
	// Cells holds, per "vtep|spine", the worst state of their links.
	Cells map[string]State `json:"cells"`
	// Uplinks is every VTEP's redundancy towards the spines, and
	// SpineLoads every spine's downlinks.
	Uplinks    []Uplinks   `json:"uplinks"`
	SpineLoads []SpineLoad `json:"spine_loads"`
	// Unobserved lists switches lacking evidence for this audit or observation.
	Unobserved []string `json:"unobserved,omitempty"`
	// Neighbors is every LLDP/CDP adjacency of the region's switches,
	// classified; VPCPairs pairs vPC peers by domain.
	Neighbors []Neighbor `json:"neighbors"`
	VPCPairs  []VPCPair  `json:"vpc_pairs,omitempty"`
}

// VPCPair is a vPC domain, its two switches and, per switch, the
// observed peer-link.
type VPCPair struct {
	Domain   int       `json:"domain"`
	Switches [2]string `json:"switches"`
	// PeerLinks are indexed like Switches; nil when vPC was not collected.
	PeerLinks [2]*PeerLink `json:"peer_links"`
}

// PeerLink is a vPC peer-link as one member of the pair reports it.
type PeerLink struct {
	Port        string   `json:"port"`
	Up          bool     `json:"up"`
	Virtual     bool     `json:"virtual,omitempty"`
	Members     []string `json:"members,omitempty"`
	PeerOK      bool     `json:"peer_ok"`
	KeepaliveOK bool     `json:"keepalive_ok"`
}

func peerLinkOf(sw *device.Switch) *PeerLink {
	if sw == nil || !sw.Has(device.DimVPC) || sw.State.VPC == nil {
		return nil
	}
	v := sw.State.VPC
	pl := &PeerLink{Virtual: v.VirtualPeerLink, PeerOK: v.PeerOK, KeepaliveOK: v.KeepaliveOK}
	for _, l := range v.PeerLinks {
		pl.Port, _ = device.CanonicalInterface(l.Port)
		pl.Up = l.Up
	}
	for _, p := range sw.State.PortChannels {
		if name, _ := device.CanonicalInterface(p.Name); name == pl.Port && pl.Port != "" {
			for _, m := range p.Members {
				port, _ := device.CanonicalInterface(m.Port)
				pl.Members = append(pl.Members, port)
			}
		}
	}
	return pl
}

// PairOf returns the vPC pair the switch belongs to.
func (a *Audit) PairOf(sw string) (VPCPair, bool) {
	for _, p := range a.VPCPairs {
		if p.Switches[0] == sw || p.Switches[1] == sw {
			return p, true
		}
	}
	return VPCPair{}, false
}

// Faults returns the links that need attention, lowest layer first.
func (a *Audit) Faults() []LinkCheck {
	var out []LinkCheck
	for _, c := range a.Links {
		if c.Diagnosis != nil {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(x, y LinkCheck) int { return cmp.Compare(x.Diagnosis.Fault, y.Diagnosis.Fault) })
	return out
}

// Asymmetric returns the VTEPs whose healthy uplinks differ in speed.
func (a *Audit) Asymmetric() []Uplinks {
	var out []Uplinks
	for _, u := range a.Uplinks {
		if u.Asymmetric() {
			out = append(out, u)
		}
	}
	return out
}

// AtRisk returns the VTEPs that lost redundancy, worst first.
func (a *Audit) AtRisk() []Uplinks {
	var out []Uplinks
	for _, u := range a.Uplinks {
		if u.Redundancy.AtRisk() {
			out = append(out, u)
		}
	}
	slices.SortStableFunc(out, func(x, y Uplinks) int { return cmp.Compare(y.Redundancy, x.Redundancy) })
	return out
}

// NeighborName reduces a LLDP/CDP device ID ("LEF01.example.net(FDO123)") to
// the switch name.
func NeighborName(id string) string {
	if prefix, _, ok := strings.Cut(id, "("); ok && prefix != "" {
		id = prefix
	}
	if prefix, _, ok := strings.Cut(id, "."); ok && prefix != "" {
		id = prefix
	}
	return strings.TrimSpace(id)
}

type portKey struct{ sw, port string }

// A local port can have repeated advertisements or conflicting neighbors.
// Only a single distinct endpoint can confirm a declared link.
type neighborIndex map[portKey][]Adjacency

func (adjacencies neighborIndex) normalize() {
	for k, rows := range adjacencies {
		if len(rows) < 2 {
			continue
		}
		slices.SortFunc(rows, func(a, b Adjacency) int {
			return cmp.Or(cmp.Compare(a.Neighbor, b.Neighbor), cmp.Compare(a.RemotePort, b.RemotePort))
		})
		adjacencies[k] = slices.Compact(rows)
	}
}

func conflictDetail(rows []Adjacency) string {
	names := make([]string, len(rows))
	for i, row := range rows {
		names[i] = row.Neighbor + " " + row.RemotePort
	}
	return fmt.Sprintf("%s %s 的 LLDP/CDP 邻接冲突，需核对 %s", rows[0].Switch, rows[0].Port, strings.Join(names, "、"))
}

// Run audits a region.
func Run(r *fabric.Region, switches []*device.Switch) Audit {
	a := Audit{Region: r.Name, Cells: map[string]State{}}
	byName := map[string]*device.Switch{}
	adjacencies := neighborIndex{}
	a.Discovery = map[string]device.Discovery{}
	dual := map[string]bool{}
	ev := &evidenceSet{byName: byName, ports: ports{}, ospf: device.IndexOSPF(r, switches)}
	for _, sw := range switches {
		byName[sw.Name] = sw
		a.Discovery[sw.Name] = sw.Discovery()
		dual[sw.Name] = sw.Has(device.DimCDP) && sw.Has(device.DimLLDP)
		indexPorts(sw, ev.ports)
		for n := range Advertisements(sw) {
			adj := Adjacency{Switch: sw.Name, Port: n.Port, Neighbor: n.Device, RemotePort: n.RemotePort}
			k := portKey{sw.Name, n.Port}
			adjacencies[k] = append(adjacencies[k], adj)
		}
	}
	adjacencies.normalize()
	declared := map[portKey]bool{}
	for _, original := range r.Links {
		l := *original
		l.A.Interface, _ = device.CanonicalInterface(l.A.Interface)
		l.B.Interface, _ = device.CanonicalInterface(l.B.Interface)
		declared[portKey{l.A.Switch, l.A.Interface}] = true
		declared[portKey{l.B.Switch, l.B.Interface}] = true
		a.Links = append(a.Links, check(&l, byName, adjacencies))
	}
	if r.Underlay != nil {
		a.Links = append(a.Links, undeclared(r, adjacencies, declared)...)
	}
	for i := range a.Links {
		link := &a.Links[i]
		if dual[link.A.Switch] && a.Discovery[link.A.Switch].Conflicted(link.A.Interface) || dual[link.B.Switch] && a.Discovery[link.B.Switch].Conflicted(link.B.Interface) {
			link.State, link.Detail = StateUnknown, "邻居证据冲突，待核实"
		}
		ev.probe(link)
	}
	a.matrix(r)
	a.redundancy(r)
	a.Neighbors = neighbors(r, switches, a.Links, ev)
	for i := range a.Uplinks {
		a.Uplinks[i].BGP = sessions(r, byName[a.Uplinks[i].Switch])
	}
	for _, p := range r.VPCPairs {
		pair := VPCPair{Domain: p.Domain, Switches: [2]string{p.Members[0].Switch, p.Members[1].Switch}}
		for i, name := range pair.Switches {
			pair.PeerLinks[i] = peerLinkOf(byName[name])
		}
		a.VPCPairs = append(a.VPCPairs, pair)
	}
	for _, s := range r.Switches {
		if _, ok := byName[s.Name]; !ok {
			a.Unobserved = append(a.Unobserved, s.Name)
		}
	}
	return a
}

func linkName(x, y fabric.LinkEnd) string {
	return fmt.Sprintf("%s %s ↔ %s %s", x.Switch, x.Interface, y.Switch, y.Interface)
}

func check(l *fabric.Link, byName map[string]*device.Switch, adjacencies neighborIndex) LinkCheck {
	c := LinkCheck{A: l.A, B: l.B, Name: linkName(l.A, l.B)}
	seenA, seenB := has(byName, l.A.Switch), has(byName, l.B.Switch)
	a := adjacencies[portKey{l.A.Switch, l.A.Interface}]
	b := adjacencies[portKey{l.B.Switch, l.B.Interface}]
	switch {
	case slices.ContainsFunc(a, unidentified) || slices.ContainsFunc(b, unidentified):
		c.State, c.Detail = StateUnknown, "邻居缺少可核实的设备名或端口"
	case len(a) > 1:
		c.State, c.Detail = StateMiscabled, conflictDetail(a)
	case len(b) > 1:
		c.State, c.Detail = StateMiscabled, conflictDetail(b)
	case len(a) == 1 && (a[0].Neighbor != l.B.Switch || a[0].RemotePort != l.B.Interface):
		c.State, c.Detail = StateMiscabled, fmt.Sprintf("%s %s 实际连接 %s %s", l.A.Switch, l.A.Interface, a[0].Neighbor, a[0].RemotePort)
	case len(b) == 1 && (b[0].Neighbor != l.A.Switch || b[0].RemotePort != l.A.Interface):
		c.State, c.Detail = StateMiscabled, fmt.Sprintf("%s %s 实际连接 %s %s", l.B.Switch, l.B.Interface, b[0].Neighbor, b[0].RemotePort)
	case len(a) == 1 && len(b) == 1:
		c.State = StateOK
	case seenA && seenB && len(a) == 0 && len(b) == 0:
		c.State, c.Detail = StateMissing, "两端 LLDP/CDP 均未看到对端"
	case seenA && seenB:
		c.State, c.Detail = StateMissing, "仅一端 LLDP/CDP 看到对端"
	default:
		c.State = StateUnknown
	}
	c.Mismatch = mismatch(l, byName)
	return c
}

func unidentified(a Adjacency) bool { return a.Neighbor == "" || a.RemotePort == "" }

func has(byName map[string]*device.Switch, name string) bool {
	sw, ok := byName[name]
	return ok && NeighborSource(sw) != ""
}

// mismatch compares the two ends' configuration.
func mismatch(l *fabric.Link, byName map[string]*device.Switch) []string {
	a, okA := byName[l.A.Switch]
	b, okB := byName[l.B.Switch]
	if !okA || !okB || a.Config == nil || b.Config == nil {
		return nil
	}
	ia, okA := a.Config.Interfaces[l.A.Interface]
	ib, okB := b.Config.Interfaces[l.B.Interface]
	if !okA || !okB {
		return []string{"接口缺失"}
	}
	var out []string
	if ia.MTU != ib.MTU {
		out = append(out, fmt.Sprintf("MTU %d/%d", ia.MTU, ib.MTU))
	}
	oa, ob := ospfOf(ia), ospfOf(ib)
	if oa != ob {
		out = append(out, fmt.Sprintf("OSPF %s/%s", oa, ob))
	}
	pa, _ := ia.Primary()
	pb, _ := ib.Primary()
	if !pa.IsValid() || !pb.IsValid() || pa.Masked() != pb.Masked() {
		out = append(out, fmt.Sprintf("子网 %s/%s", pa, pb))
	}
	return out
}

func ospfOf(i device.Interface) string {
	if i.OSPF == nil {
		return "-"
	}
	p2p := ""
	if i.OSPF.PointToPoint {
		p2p = " p2p"
	}
	return i.OSPF.Process + " area " + i.OSPF.Area + p2p
}

// undeclared reports VTEP–spine adjacencies on ports no link declares.
func undeclared(r *fabric.Region, adjacencies neighborIndex, declared map[portKey]bool) []LinkCheck {
	var out []LinkCheck
	keys := slices.SortedFunc(maps.Keys(adjacencies), func(x, y portKey) int { return cmp.Or(cmp.Compare(x.sw, y.sw), cmp.Compare(x.port, y.port)) })
	for _, k := range keys {
		local, ok := r.Switch(k.sw)
		if !ok || !local.Role.VTEP() || declared[k] {
			continue
		}
		for _, adj := range adjacencies[k] {
			remote, ok := r.Switch(adj.Neighbor)
			if !ok || remote.Role != fabric.RoleSpine || unidentified(adj) {
				continue
			}
			x := fabric.LinkEnd{Switch: k.sw, Interface: k.port}
			y := fabric.LinkEnd{Switch: adj.Neighbor, Interface: adj.RemotePort}
			out = append(out, LinkCheck{A: x, B: y, Name: linkName(x, y), State: StateUndeclared, Detail: "发现邻居但意图未声明"})
		}
	}
	return out
}

func (a *Audit) matrix(r *fabric.Region) {
	for _, s := range r.VTEPs() {
		a.VTEPs = append(a.VTEPs, s.Name)
	}
	for _, s := range r.ByRole(fabric.RoleSpine) {
		a.Spines = append(a.Spines, s.Name)
	}
	for _, c := range a.Links {
		v, sp := c.A.Switch, c.B.Switch
		if rs, ok := r.Switch(v); ok && rs.Role == fabric.RoleSpine {
			v, sp = sp, v
		}
		key := v + "|" + sp
		if cur, ok := a.Cells[key]; !ok || worse(c.State, cur) {
			a.Cells[key] = c.State
		}
	}
	for _, v := range a.VTEPs {
		for _, sp := range a.Spines {
			if _, ok := a.Cells[v+"|"+sp]; !ok {
				a.Unmeshed = append(a.Unmeshed, v+" ↔ "+sp)
			}
		}
	}
}

// worse ranks states for the matrix: problems over unknown over OK.
func worse(x, y State) bool {
	rank := func(s State) int {
		switch s {
		case StateOK:
			return 0
		case StateUnknown:
			return 1
		case StateUndeclared:
			return 2
		case StateMissing:
			return 3
		case StateMiscabled:
			return 4
		default:
			return 1
		}
	}
	return rank(x) > rank(y)
}
