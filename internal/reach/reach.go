// Package reach traces the forwarding path between two endpoints of the
// fabric and verifies it hop by hop, in both directions: the access port,
// the VNI, the EVPN route the ingress VTEP holds for the destination and
// the VTEP it points to, the NVE peer, the underlay uplinks of both VTEPs,
// and the egress port.
//
// Two endpoints in the same VNI are bridged. Endpoints in different VNIs
// of one VRF are routed through the anycast gateway and the VRF's L3VNI.
// Inter-VRF routing and external policies require separate proof. A failing hop names the
// break; a hop whose evidence was not collected is unknown, never healthy.
//
// The package performs no I/O.
package reach

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/topology"
)

// Mode is how the fabric forwards between the two endpoints.
type Mode uint8

// Modes.
const (
	ModeUnknown Mode = iota
	// ModeLocal: both endpoints are on the same switch and VLAN.
	ModeLocal
	// ModeBridged: same L2VNI, carried as EVPN type-2 MAC routes.
	ModeBridged
	// ModeRouted: same VRF, routed by the anycast gateway over the L3VNI.
	ModeRouted
	// ModeSeparated: different VRFs; traffic must leave the fabric through
	// a border or a firewall.
	ModeSeparated
)

// String returns the Chinese label.
func (m Mode) String() string {
	switch m {
	case ModeLocal:
		return "本机交换"
	case ModeBridged:
		return "二层桥接"
	case ModeRouted:
		return "三层路由"
	case ModeSeparated:
		return "跨 VRF"
	case ModeUnknown:
		return "未知"
	default:
		return "未知"
	}
}

// Code returns the stable identifier used in machine-readable results.
func (m Mode) Code() string {
	switch m {
	case ModeLocal:
		return "local"
	case ModeBridged:
		return "bridged"
	case ModeRouted:
		return "routed"
	case ModeSeparated:
		return "separated"
	case ModeUnknown:
		return "unknown"
	default:
		return "unknown"
	}
}

// MarshalText encodes the label.
func (m Mode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// Hop is one verified step of the path.
type Hop struct {
	Direction string           `json:"direction"`
	Step      string           `json:"step"`
	Verdict   topology.Verdict `json:"verdict"`
	Evidence  string           `json:"evidence,omitempty"`
	Hint      string           `json:"hint,omitempty"`
}

// End is one endpoint as the fabric places it.
type End struct {
	Region string      `json:"region"`
	Query  string      `json:"query"`
	Switch string      `json:"switch"`
	Port   string      `json:"port,omitempty"`
	VLAN   fabric.VLAN `json:"vlan"`
	VNI    fabric.VNI  `json:"vni"`
	MAC    fabric.MAC  `json:"mac"`
	IP     string      `json:"ip,omitempty"`
	VRF    string      `json:"vrf,omitempty"`
}

// Trace is the verified path between two endpoints.
type Trace struct {
	From        End        `json:"from"`
	To          End        `json:"to"`
	Mode        Mode       `json:"mode"`
	ModeCode    string     `json:"mode_code"`
	VerdictCode string     `json:"verdict_code"`
	L3VNI       fabric.VNI `json:"l3vni,omitempty"`
	// Spines are common healthy uplinks. RIB and hardware forwarding
	// decisions cannot be deduced from topology alone.
	Spines  []string         `json:"spines,omitempty"`
	Hops    []Hop            `json:"hops"`
	Verdict topology.Verdict `json:"verdict"`
	// Break is the first failing hop, if any.
	Break *Hop `json:"break,omitempty"`
	// BranchSummary is the aggregate hop for multi-attachment display.
	BranchSummary *Hop `json:"-"`
}

// Fabric is what a trace reads: the endpoint index, the observed switches
// and the topology audits of their regions.
type Fabric struct {
	Index    *endpoint.Index
	Switches []*device.Switch
	Audits   []topology.Audit
}

// Trace verifies the path from one endpoint to the other, given each as a
// MAC or an IP address.
func (f Fabric) Trace(from, to string) (Trace, error) {
	return f.TraceScoped(from, to, "", "")
}

// TraceScoped resolves each endpoint inside its requested VRF before selecting an attachment.
func (f Fabric) TraceScoped(from, to, srcVRF, dstVRF string) (Trace, error) {
	return f.TraceIn(from, to, endpoint.Scope{VRF: srcVRF}, endpoint.Scope{VRF: dstVRF})
}

// TraceIn applies independent scopes before resolving either attachment.
func (f Fabric) TraceIn(from, to string, src, dst endpoint.Scope) (Trace, error) {
	left, err := f.attachments(from, src)
	if err != nil {
		return Trace{}, err
	}
	right, err := f.attachments(to, dst)
	if err != nil {
		return Trace{}, err
	}
	if len(left) == 1 && len(right) == 1 {
		return f.branch(left[0], right[0]), nil
	}
	return f.branches(left, right), nil
}

// ErrNotFound reports an endpoint no switch has learned.
var ErrNotFound = fmt.Errorf("reach: endpoint not learned")

// ErrIncomplete reports insufficient evidence to identify an attachment.
var ErrIncomplete = fmt.Errorf("reach: incomplete endpoint evidence")

// ErrAmbiguous reports multiple possible endpoint attachments.
var ErrAmbiguous = fmt.Errorf("reach: ambiguous endpoint")

// Candidates lists the observed endpoint claims used to resolve a scoped trace.
// Remote sightings retain their producer; a remote sighting alone cannot establish an attachment.
func (f Fabric) Candidates(query, vrf string) endpoint.Result {
	return f.CandidatesIn(query, endpoint.Scope{VRF: vrf})
}

// CandidatesIn applies exactly the same region and network scope as TraceIn.
func (f Fabric) CandidatesIn(query string, scope endpoint.Scope) endpoint.Result {
	return f.Index.LookupScoped(query, scope)
}

func (f Fabric) branch(a, b End) Trace {
	t := Trace{From: a, To: b, Mode: mode(a, b)}
	sa, sb := f.switchOf(a.Region, a.Switch), f.switchOf(b.Region, b.Switch)
	// Equal VNIs and VRF names do not establish a cross-region path.
	if sa == nil || sb == nil || a.Region != b.Region || sa.Region != sb.Region {
		t.Mode = ModeUnknown
	}
	if t.Mode == ModeRouted && sa != nil && sa.Config != nil {
		t.L3VNI = sa.Config.VRFs[t.From.VRF].VNI
	}
	h := &hops{}
	h.access("去程", sa, a)
	h.segment("去程", sa, a, t)
	if a.Region != b.Region {
		h.add("去程", "跨 Fabric", topology.VerdictUnknown, "两端分别位于 "+a.Region+" 和 "+b.Region+"，没有跨域转发证据", "分别检查两个 Fabric 的边界路由")
	} else if t.Mode == ModeUnknown {
		h.add("去程", "转发模式", topology.VerdictUnknown, "无法确定两端是否共享二层网络或路由域", "核对两端的 VLAN、VNI 和网关 VRF")
	}
	if t.Mode == ModeSeparated {
		h.add("去程", "VRF", topology.VerdictUnknown, fmt.Sprintf("源在 VRF %s，目的在 VRF %s，尚未验证跨 VRF 路由", dash(t.From.VRF), dash(t.To.VRF)),
			"核对路由导入、边界路由及防火墙策略")
	}
	if t.Mode == ModeBridged || t.Mode == ModeRouted {
		h.overlay("去程", f, sa, a, b, t.Mode)
		h.overlay("回程", f, sb, b, a, t.Mode)
		t.Spines = h.underlay(f, a.Region, a.Switch, b.Switch)
		if len(t.Spines) > 0 {
			h.mtu(f, t, sa, sb)
		}
	}
	h.segment("目的", sb, b, t)
	h.access("目的", sb, b)
	t.Hops = h.list
	t.Verdict = topology.VerdictOK
hopsCheck:
	for i, x := range t.Hops {
		switch x.Verdict {
		case topology.VerdictFail:
			t.Verdict, t.Break = topology.VerdictFail, &t.Hops[i]
			break hopsCheck
		case topology.VerdictUnknown:
			t.Verdict = topology.VerdictUnknown
		case topology.VerdictOK:
		}
	}
	t.ModeCode, t.VerdictCode = t.Mode.Code(), t.Verdict.Code()
	return t
}

func (f Fabric) attachments(query string, scope endpoint.Scope) ([]End, error) {
	res := f.Index.LookupScoped(query, scope)
	if res.Status == "ambiguous" || res.Status == "conflict" {
		return nil, fmt.Errorf("%w: %s, specify region and VRF", ErrAmbiguous, query)
	}
	if len(res.Attached) == 0 && scope.VRF != "" && len(f.Index.LookupScoped(query, endpoint.Scope{Region: scope.Region, VLAN: scope.VLAN, VNI: scope.VNI}).Attached) > 0 {
		return nil, fmt.Errorf("%w: %s in %s", ErrIncomplete, query, scope.VRF)
	}
	if len(res.Attached) == 0 {
		if len(res.Remote) > 0 {
			return nil, fmt.Errorf("%w: %s observed remotely, attachment unknown", ErrIncomplete, query)
		}
		if len(res.Missing) != 0 {
			return nil, fmt.Errorf("%w: %s (%s)", ErrIncomplete, query, strings.Join(res.Missing, ", "))
		}
		return nil, fmt.Errorf("%w: %s", ErrNotFound, query)
	}
	if res.Status == "incomplete" {
		return nil, fmt.Errorf("%w: %s vPC forwarding evidence", ErrIncomplete, query)
	}
	l := res.Attached[0]
	for _, other := range res.Attached[1:] {
		sameSite := other.Switch == l.Switch && attachment(other) == attachment(l) || other.Switch != l.Switch && res.Status == "dual_homed"
		if other.MAC != l.MAC || !sameSegment(l, other) || !sameSite {
			return nil, fmt.Errorf("%w: %s (%s/%s, %s/%s)", ErrAmbiguous, query, l.Switch, l.Port, other.Switch, other.Port)
		}
	}
	ends := make([]End, 0, 2)
	for _, loc := range res.Attached {
		if !f.complete(loc) || slices.ContainsFunc(ends, func(e End) bool { return e.Switch == loc.Switch }) {
			continue
		}
		ends = append(ends, f.attachmentEnd(query, loc, res))
	}
	expected := 1
	if res.Status == "dual_homed" {
		expected = 2
	}
	if len(ends) != expected {
		return nil, fmt.Errorf("%w: %s attachment table", ErrIncomplete, query)
	}
	slices.SortFunc(ends, func(a, b End) int { return cmp.Compare(a.Switch, b.Switch) })
	if _, err := netip.ParseAddr(query); err == nil && slices.ContainsFunc(ends, func(e End) bool { return e.IP == "" }) {
		return nil, fmt.Errorf("%w: %s address binding", ErrIncomplete, query)
	}
	return ends, nil
}

func (f Fabric) attachmentEnd(query string, l endpoint.Location, res endpoint.Result) End {
	e := End{Region: l.Region, Query: query, Switch: l.Switch, Port: attachment(l), VRF: l.VRF, VLAN: l.VLAN, VNI: l.VNI, MAC: l.MAC, IP: l.IP}
	if e.IP == "" {
		for _, x := range append(slices.Clone(res.Attached), res.Remote...) {
			if x.MAC == l.MAC && x.IP != "" && sameSegment(l, x) && f.complete(x) {
				e.IP = x.IP
				break
			}
		}
	}
	return e
}

// sameSegment falls back to the local VLAN only when neither observation
// has a VNI. A known VNI can bridge different VLANs within the region.
func sameSegment(a, b endpoint.Location) bool {
	return a.Region == b.Region && a.VRF == b.VRF && a.VNI == b.VNI && (a.VNI != 0 || a.VLAN == b.VLAN)
}

func (f Fabric) complete(l endpoint.Location) bool {
	sw := f.switchOf(l.Region, l.Switch)
	return sw != nil && sw.Has(l.Source) && (l.PortSource == "" || sw.Has(l.PortSource))
}

func (f Fabric) switchOf(region, name string) *device.Switch {
	var found *device.Switch
	for _, sw := range f.Switches {
		if sw.Name == name && (sw.Region == region || sw.Region == "") {
			if found != nil {
				return nil // the name cannot identify one observation
			}
			found = sw
		}
	}
	return found
}

func attachment(l endpoint.Location) string {
	if l.Bundle != "" {
		return l.Bundle
	}
	return l.Port
}

func mode(a, b End) Mode {
	switch {
	case a.Switch == b.Switch && a.VLAN != 0 && a.VLAN == b.VLAN:
		if a.VRF != b.VRF || a.VNI != b.VNI {
			return ModeUnknown
		}
		return ModeLocal
	case a.VNI != 0 && a.VNI == b.VNI:
		if a.VRF != b.VRF {
			return ModeUnknown
		}
		return ModeBridged
	case a.VRF == "" || b.VRF == "":
		return ModeUnknown
	case a.VRF == b.VRF:
		return ModeRouted
	default:
		return ModeSeparated
	}
}

type hops struct{ list []Hop }

func (h *hops) add(dir, step string, v topology.Verdict, evidence, hint string) {
	h.list = append(h.list, Hop{Direction: dir, Step: step, Verdict: v, Evidence: evidence, Hint: hint})
}

// access verifies the endpoint's port: up, and carrying its VLAN.
func (h *hops) access(dir string, sw *device.Switch, e End) {
	step := "接入 " + e.Switch + " " + e.Port
	switch {
	case sw == nil:
		h.add(dir, step, topology.VerdictUnknown, "快照中没有该交换机", "")
		return
	case !sw.Has(device.DimInterfaces):
		h.add(dir, step, topology.VerdictUnknown, "未采集接口状态", "")
		return
	}
	st, ok := sw.State.Port(e.Port)
	switch {
	case !ok:
		h.add(dir, step, topology.VerdictUnknown, "接口表中没有该端口", "")
	case !st.Up:
		h.add(dir, step, topology.VerdictFail, "端口 "+st.Status+" "+st.Reason, "检查终端网卡、线缆与端口状态")
	default:
		if !sw.Configured() {
			h.add(dir, step, topology.VerdictUnknown, "缺少接口配置", "")
			return
		}
		name, _ := device.CanonicalInterface(e.Port)
		i, ok := sw.Config.Interfaces[name]
		if !ok || !i.Layer2 || e.VLAN == 0 {
			h.add(dir, step, topology.VerdictUnknown, "缺少二层端口或 VLAN 证据", "")
			return
		}
		if !i.Carries(e.VLAN) {
			h.add(dir, step, topology.VerdictFail, fmt.Sprintf("端口 up，但未放行 VLAN %d", e.VLAN), "在端口的 allowed vlan 中加入该 VLAN（fabric assign --extend-networks）")
			return
		}
		speed, _, _ := strings.Cut(st.Speed, "(")
		h.add(dir, step, topology.VerdictOK, fmt.Sprintf("端口 up %s，VLAN %d", speed, e.VLAN), "")
	}
}

// segment verifies the endpoint's L2VNI and, when routed, its gateway SVI
// and the VRF's L3VNI on its VTEP.
func (h *hops) segment(dir string, sw *device.Switch, e End, t Trace) {
	if t.Mode == ModeLocal || t.Mode == ModeUnknown || sw == nil {
		return
	}
	h.vni(dir, sw, e.VNI, "L2", e.VLAN.String())
	if t.Mode != ModeRouted {
		return
	}
	step := fmt.Sprintf("网关 %s Vlan%d", e.Switch, e.VLAN)
	if !sw.Configured() {
		h.add(dir, step, topology.VerdictUnknown, "缺少完整运行配置", "")
		return
	}
	name := fmt.Sprintf("Vlan%d", e.VLAN)
	i, ok := sw.Config.Interfaces[name]
	st, observed := sw.State.Port(name)
	switch {
	case !ok || len(i.Addresses) == 0:
		h.add(dir, step, topology.VerdictFail, "VTEP 上没有该 VLAN 的网关 SVI 地址", "为该网络配置 anycast 网关（fabric network add）")
	case i.Admin == device.AdminDown:
		h.add(dir, step, topology.VerdictFail, "网关 SVI 被 shutdown", "")
	case !observed || !sw.Has(device.DimInterfaces):
		h.add(dir, step, topology.VerdictUnknown, "缺少网关 SVI 的运行状态", "核对接口状态和 VLAN 成员")
	case !st.Up:
		h.add(dir, step, topology.VerdictFail, "网关 SVI 状态 "+st.Status, "检查 SVI 与 VLAN 运行状态")
	default:
		h.add(dir, step, topology.VerdictOK, fmt.Sprintf("SVI %s，VRF %s", i.Addresses[0], dash(i.VRF)), "")
	}
	if t.From.Switch == t.To.Switch {
		// Routed between two SVIs of one VTEP: the L3VNI is not used.
		return
	}
	if vni := sw.Config.VRFs[e.VRF].VNI; vni != 0 {
		if t.L3VNI != 0 && t.L3VNI != vni {
			h.add(dir, "L3VNI "+e.Switch, topology.VerdictFail, "两端 VRF 的 L3VNI 不一致", "核对两端 VRF 映射")
			return
		}
		h.vni(dir, sw, vni, "L3", e.VRF)
	} else {
		h.add(dir, "L3VNI "+e.Switch, topology.VerdictFail, "VRF "+dash(e.VRF)+" 未配置 L3VNI", "为 VRF 配置 vni 并在 nve 中 associate-vrf")
	}
}

func (h *hops) vni(dir string, sw *device.Switch, vni fabric.VNI, layer, domain string) {
	step := fmt.Sprintf("%sVNI %d %s", layer, vni, sw.Name)
	if vni == 0 {
		h.add(dir, step, topology.VerdictUnknown, "缺少 VNI 映射", "")
		return
	}
	if !sw.Has(device.DimNVEVNIs) {
		h.add(dir, step, topology.VerdictUnknown, "未采集 NVE VNI 表", "")
		return
	}
	for i, v := range sw.State.NVEVNIs {
		if v.VNI == vni {
			if slices.ContainsFunc(sw.State.NVEVNIs[i+1:], func(row device.NVEVNI) bool { return row.VNI == vni }) {
				h.add(dir, step, topology.VerdictUnknown, "同一 VNI 匹配多行，无法唯一核实", "")
				return
			}
			if v.Layer == "" || v.Domain == "" {
				h.add(dir, step, topology.VerdictUnknown, "缺少 VNI 层级或所属域", "")
			} else if v.Layer != layer || v.Domain != domain {
				h.add(dir, step, topology.VerdictFail, "VNI 类型或所属域不匹配", "核对 VNI 与 VLAN 或 VRF 的映射")
			} else if v.Up {
				h.add(dir, step, topology.VerdictOK, "Up", "")
			} else {
				h.add(dir, step, topology.VerdictFail, "状态 "+v.State, "检查 NVE 成员、EVPN 实例与 VLAN 是否完整（fabric check --switch "+sw.Name+"）")
			}
			return
		}
	}
	h.add(dir, step, topology.VerdictFail, "VTEP 上没有该 VNI", "该网络未扩展到这台 VTEP（请核对 fabric assign --extend-networks）")
}

// overlay verifies that the ingress VTEP holds an EVPN route to the
// destination pointing at the destination's VTEP, and that the NVE peer
// to that VTEP is up.
func (h *hops) overlay(dir string, f Fabric, sw *device.Switch, src, dst End, m Mode) {
	if src.Switch == dst.Switch {
		h.add(dir, "本机转发 "+src.Switch, topology.VerdictOK, "两端在同一台 VTEP，经网关 SVI 本地路由", "")
		return
	}
	dim, what := device.DimL2Routes, "MAC "+string(dst.MAC)
	if m == ModeRouted {
		dim, what = device.DimMACIPs, "IP "+dst.IP
	}
	step := fmt.Sprintf("EVPN %s 学到 %s", src.Switch, what)
	if sw == nil || !sw.Has(dim) || m == ModeRouted && dst.IP == "" {
		h.add(dir, step, topology.VerdictUnknown, "缺少目的地址或对应的 EVPN 路由表", "")
		return
	}
	routes, incomplete := f.routes(src, dst, dim)
	if incomplete {
		h.add(dir, step, topology.VerdictUnknown, "EVPN 路由缺少可核实的转发域", "核对目的 VNI、VRF 和来源区域")
		if len(routes) == 0 {
			return
		}
	}
	if len(routes) == 0 {
		h.add(dir, step, topology.VerdictFail, src.Switch+" 没有到 "+what+" 的 EVPN 路由",
			"检查 "+dst.Switch+" 是否通告（本地是否学到）、两端到 spine 的 BGP EVPN 会话与 route-target")
		return
	}
	for _, route := range routes {
		if route.VTEP == "" || len(route.Owners) == 0 {
			h.add(dir, step, topology.VerdictUnknown, "无法核实下一跳 VTEP 的归属", "")
			continue
		}
		if !slices.Contains(route.Owners, dst.Switch) && !peerOwns(f, route.Owners, dst) {
			h.add(dir, step, topology.VerdictFail, fmt.Sprintf("下一跳 %s（%s），不是目的所在的 %s", route.VTEP, strings.Join(route.Owners, "/"), dst.Switch),
				"终端可能已迁移而旧路由未撤销，或存在重复 MAC（fabric check --severity high）")
			continue
		}
		h.add(dir, step, topology.VerdictOK, fmt.Sprintf("下一跳 VTEP %s（%s）", route.VTEP, strings.Join(route.Owners, "/")), "")
		h.nvePeer(dir, sw, route.VTEP)
	}
}

func (f Fabric) routes(src, dst End, dim evidence.Dimension) ([]endpoint.Location, bool) {
	var routes []endpoint.Location
	incomplete := false
	for _, l := range f.Index.LookupScoped(string(dst.MAC), endpoint.Scope{Region: src.Region}).Remote {
		if l.Switch != src.Switch || l.Source != dim || dim == device.DimMACIPs && l.IP != dst.IP {
			continue
		}
		if l.Conflict || l.VNI == 0 || l.VNI == dst.VNI && l.VRF == "" && dst.VRF != "" {
			incomplete = true
			continue
		}
		if l.VNI == dst.VNI && l.VRF == dst.VRF {
			routes = append(routes, l)
		}
	}
	return routes, incomplete
}

// A route via the other peer is valid only when the same binding was
// positively observed on both active legs inside the destination's scope.
func peerOwns(f Fabric, owners []string, dst End) bool {
	r := f.CandidatesIn(dst.Query, endpoint.Scope{Region: dst.Region, VRF: dst.VRF, VNI: dst.VNI})
	return r.Status == "dual_homed" && slices.ContainsFunc(r.Attached, func(l endpoint.Location) bool {
		return l.MAC == dst.MAC && slices.Contains(owners, l.Switch)
	})
}

func (h *hops) nvePeer(dir string, sw *device.Switch, vtep string) {
	step := "NVE 对端 " + sw.Name + " → " + vtep
	if !sw.Has(device.DimNVEPeers) {
		h.add(dir, step, topology.VerdictUnknown, "未采集 NVE 对端表", "")
		return
	}
	for i, p := range sw.State.NVEPeers {
		if p.Peer == vtep {
			if slices.ContainsFunc(sw.State.NVEPeers[i+1:], func(row device.NVEPeer) bool { return row.Peer == vtep }) {
				h.add(dir, step, topology.VerdictUnknown, "同一 NVE 对端匹配多行，无法唯一核实", "")
				return
			}
			if p.Up {
				h.add(dir, step, topology.VerdictOK, "Up "+p.Uptime, "")
			} else {
				h.add(dir, step, topology.VerdictFail, "状态 "+p.State, "检查两端 VTEP 地址的底层可达性（OSPF、loopback 通告）")
			}
			return
		}
	}
	h.add(dir, step, topology.VerdictFail, "没有到该 VTEP 的 NVE 对端", "检查底层路由是否能到达对端 VTEP 地址")
}

// underlay verifies both VTEPs keep healthy uplinks and returns the
// common spines as topology candidates, independent of installed routes.
func (h *hops) underlay(f Fabric, region, a, b string) []string {
	if a == b {
		return nil
	}
	ups := map[string]topology.Uplinks{}
	for _, au := range f.Audits {
		if au.Region != region {
			continue
		}
		for _, u := range au.Uplinks {
			ups[u.Switch] = u
		}
	}
	ua, oka := ups[a]
	ub, okb := ups[b]
	step := "底层 " + a + " ⇄ " + b
	switch {
	case !oka || !okb || ua.Redundancy == topology.RedundancyUnknown || ub.Redundancy == topology.RedundancyUnknown:
		h.add("底层", step, topology.VerdictUnknown, "缺少上行证据", "")
		return nil
	case ua.Healthy == 0 || ub.Healthy == 0:
		h.add("底层", step, topology.VerdictFail, fmt.Sprintf("%s 健康上行 %d/%d，%s 健康上行 %d/%d", a, ua.Healthy, ua.Declared, b, ub.Healthy, ub.Declared),
			"fabric topology --switch 查看失联的 VTEP")
		return nil
	}
	var both []string
	for _, s := range ua.Spines {
		if slices.Contains(ub.Spines, s) {
			both = append(both, s)
		}
	}
	if len(both) == 0 {
		h.add("底层", step, topology.VerdictUnknown, "未找到共同健康上联，其他转发路径待核", "核对两端到对端 VTEP 的路由")
		return nil
	}
	v, ev := topology.VerdictOK, fmt.Sprintf("共同健康上联 %s（%d 条候选），上行 %d/%d 与 %d/%d", strings.Join(both, "、"), len(both), ua.Healthy, ua.Declared, ub.Healthy, ub.Declared)
	hint := ""
	if ua.Redundancy.AtRisk() || ub.Redundancy.AtRisk() {
		hint = "至少一端已失去上行冗余"
	}
	h.add("底层", step, v, ev, hint)
	return both
}

// vxlanOverhead is what VXLAN adds to an endpoint frame on the underlay:
// outer Ethernet, IPv4, UDP and VXLAN headers.
const vxlanOverhead = 50

// defaultMTU is the NX-OS default of a routed port without "mtu".
const defaultMTU = 1500

// mtu verifies that the underlay can carry the endpoints' frames once
// encapsulated. An underlay that cannot carry a standard 1500-byte frame
// breaks the path. An endpoint-side MTU configured above what the
// underlay carries is a warning: the path works, but the largest frames
// are dropped (9216 on both SVI and underlay is the common design and
// drops frames above 9166 bytes). Layer-2 port MTU set by a network-qos
// policy is not observed, so an unconfigured access port is not judged.
func (h *hops) mtu(f Fabric, t Trace, sa, sb *device.Switch) {
	under, ok := underlayMTU(f, t.From.Region, t.From.Switch, t.To.Switch, t.Spines)
	step := "MTU 底层 " + t.From.Switch + " ⇄ " + t.To.Switch
	if !ok {
		h.add("底层", step, topology.VerdictUnknown, "未采集互联配置", "")
		return
	}
	carry := under - vxlanOverhead
	if carry < defaultMTU {
		h.add("底层", step, topology.VerdictFail, fmt.Sprintf("底层最小 MTU %d，封装后只能承载 %d 字节，标准 1500 字节报文会被丢弃", under, carry),
			"把 fabric 互联 MTU 调到 9216（意图 underlay.mtu）")
		return
	}
	for _, x := range []struct {
		sw *device.Switch
		e  End
	}{{sa, t.From}, {sb, t.To}} {
		if need, where := endpointMTU(x.sw, x.e, t.Mode); need > carry {
			h.add("底层", step, topology.VerdictOK, fmt.Sprintf("底层最小 MTU %d，可承载 %d 字节的终端报文", under, carry),
				fmt.Sprintf("%s 配置 MTU %d，大于 %d 字节的报文封装后超过底层 MTU 会被丢弃；终端巨帧请不超过 %d", where, need, carry, carry))
			return
		}
	}
	h.add("底层", step, topology.VerdictOK, fmt.Sprintf("底层最小 MTU %d，可承载 %d 字节的终端报文", under, carry), "")
}

// underlayMTU is the smallest MTU on the healthy links between the two
// VTEPs and the ECMP spines, both ends of each link counted.
func underlayMTU(f Fabric, region, a, b string, spines []string) (int, bool) {
	least, seen := 0, false
	for _, au := range f.Audits {
		if au.Region != region {
			continue
		}
		for _, c := range au.Links {
			if !c.Healthy() {
				continue
			}
			vtep, spine := c.A.Switch, c.B.Switch
			if slices.Contains(spines, vtep) {
				vtep, spine = spine, vtep
			}
			if (vtep != a && vtep != b) || !slices.Contains(spines, spine) {
				continue
			}
			for _, e := range c.Ends {
				if e.Layer == "" {
					continue
				}
				m := cmp.Or(e.MTU, defaultMTU)
				if !seen || m < least {
					least, seen = m, true
				}
			}
		}
	}
	return least, seen
}

// endpointMTU is the largest frame the endpoint's side is configured to
// accept: the access port's explicit MTU, or, when routed, the gateway
// SVI's. Zero means nothing explicit.
func endpointMTU(sw *device.Switch, e End, m Mode) (int, string) {
	if sw == nil || sw.Config == nil {
		return 0, ""
	}
	port, _ := device.CanonicalInterface(e.Port)
	if i, ok := sw.Config.Interfaces[port]; ok && i.MTU > 0 {
		return i.MTU, e.Switch + " " + port
	}
	if m == ModeRouted {
		svi := fmt.Sprintf("Vlan%d", e.VLAN)
		if i, ok := sw.Config.Interfaces[svi]; ok && i.MTU > 0 {
			return i.MTU, e.Switch + " " + svi
		}
	}
	return 0, ""
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
