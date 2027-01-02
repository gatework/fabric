package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"

	"github.com/gatework/fabric/internal/topology"
)

func printObservedTables(w io.Writer, a topology.Audit, members []*device.Switch) {
	_ = term.Printf(w, "  %s · 端口明细\n", a.Region)
	issues := newTopologyTable("范围", "问题与待核实项")
	if len(a.Observed) == 0 {
		issues.Add("区域", "无可用 LLDP/CDP 邻居表，链路状态未知")
		printConfiguredDiagram(w, members, issues)
		return
	}
	if len(a.Unobserved) > 0 {
		issues.Add("区域", fmt.Sprintf("%d 台缺少邻居表", len(a.Unobserved)))
	}
	t := newTopologyTable("本端", "端口", "状态", "速率", "协议", "邻居", "对端端口")
	rows := map[string]bool{}
	unknown := 0
	for _, n := range a.Neighbors {
		rows[n.Switch] = true
		remote, port := cmp.Or(n.Device, n.Chassis, "身份未知"), shortPort(n.RemotePort)
		if n.Redacted {
			remote, port = "远端身份已隐藏", ""
		}
		switch n.LocalState {
		case "down":
			issues.Add(n.Switch+" "+shortPort(n.Port), "有邻居记录，但本端端口为 down")
		case "unknown":
			unknown++
		}
		t.Add(n.Switch, shortPort(n.Port), n.LocalState, n.Speed, strings.ToUpper(n.Protocol), remote, port)
	}
	for _, name := range a.Observed {
		if !rows[name] {
			issues.Add(name, "邻居表为空，无法确认连线")
		}
	}
	if unknown > 0 {
		issues.Add("区域", fmt.Sprintf("%d 条邻居记录的本端状态未知", unknown))
	}
	if issues.Len() > 0 {
		issues.render(w, "  ")
	}
	if len(a.Neighbors) > 0 {
		_ = term.Printf(w, "  %s 实测（状态与速率取自本端）\n", strings.ToUpper(a.Source))
		t.render(w, "  ")
	}
}

type diagramEnd struct {
	name, port, remote string
	ip                 netip.Addr
}

func diagramPrefix(p device.Interface) (netip.Prefix, bool) {
	addr, ok := p.Primary()
	if !ok || p.Kind != device.KindEthernet || p.Layer2 || p.VRF != "" || !addr.Addr().Is4() {
		return addr, false
	}
	host := addr.Addr().As4()[3] & 3
	return addr, addr.Bits() == 31 || addr.Bits() == 30 && (host == 1 || host == 2)
}

// Only match uniquely paired routed ports within the selected region.
// These hints never enter topology audits or planning.
func configuredPeers(members []*device.Switch) map[string][]diagramEnd {
	counts := map[string]int{}
	for _, sw := range members {
		counts[sw.Name]++
	}
	subnets := map[netip.Prefix][]diagramEnd{}
	for _, sw := range members {
		if !sw.Configured() {
			continue
		}
		for name, p := range sw.Config.Interfaces {
			addr, ok := diagramPrefix(p)
			if !ok {
				continue
			}
			subnets[addr.Masked()] = append(subnets[addr.Masked()], diagramEnd{name: sw.Name, port: shortPort(name), ip: addr.Addr()})
		}
	}
	peers := map[string][]diagramEnd{}
	for ends := range maps.Values(subnets) {
		if len(ends) != 2 || counts[ends[0].name] != 1 || counts[ends[1].name] != 1 || ends[0].name == ends[1].name || ends[0].ip == ends[1].ip {
			continue
		}
		for i, x := range ends {
			y := ends[1-i]
			y.port, y.remote = x.port, y.port
			peers[x.name] = append(peers[x.name], y)
		}
	}
	return peers
}

func printConfiguredDiagram(w io.Writer, members []*device.Switch, issues *topologyTable) {
	peers := configuredPeers(members)
	var spines []string
	for _, sw := range members {
		if sw.Role == fabric.RoleSpine {
			spines = append(spines, sw.Name)
		}
		if !sw.Configured() {
			issues.Add(sw.Name, "配置缺失或不完整，无法推断连线")
		} else if len(peers[sw.Name]) == 0 {
			issues.Add(sw.Name, "范围内未找到可唯一配对的端口")
		}
	}
	var uplinks *topologyTable
	if len(spines) == 2 && len(members) > 2 {
		uplinks = spineTable(members, spines, peers, issues)
	}
	other := newTopologyTable("设备 A", "端口 A", "设备 B", "端口 B")
	for _, sw := range members {
		ends := peers[sw.Name]
		slices.SortFunc(ends, func(a, b diagramEnd) int { return device.ComparePorts(a.port, b.port) })
		for _, end := range ends {
			if sw.Name >= end.name || uplinks != nil && ((sw.Role == fabric.RoleSpine) != slices.Contains(spines, end.name)) {
				continue
			}
			other.Add(sw.Name, end.port, end.name, end.remote)
		}
	}
	issues.render(w, "  ")
	if uplinks != nil {
		_ = term.Printf(w, "  配置推断（同一 /30 或 /31，本端 → Spine，- 表示未匹配）\n")
		uplinks.render(w, "  ")
	}
	if other.Len() > 0 {
		_ = term.Printf(w, "  设备互联 · 配置推断（同一 /30 或 /31）\n")
		other.render(w, "  ")
	}
}

func spineTable(members []*device.Switch, spines []string, peers map[string][]diagramEnd, issues *topologyTable) *topologyTable {
	t := newTopologyTable("Leaf / Border", spines[0], spines[1])
	for _, sw := range members {
		if sw.Role == fabric.RoleSpine {
			continue
		}
		var ports [2][]string
		for _, end := range peers[sw.Name] {
			if i := slices.Index(spines, end.name); i >= 0 {
				ports[i] = append(ports[i], end.port+" → "+end.remote)
			}
		}
		for _, side := range ports {
			slices.SortFunc(side, func(a, b string) int {
				l, _, _ := strings.Cut(a, " → ")
				r, _, _ := strings.Cut(b, " → ")
				return device.ComparePorts(l, r)
			})
		}
		left, right := len(ports[0]), len(ports[1])
		switch {
		case left != right:
			issues.Add(sw.Name, fmt.Sprintf("推断上行数量不对称：%s %d 条，%s %d 条", spines[0], left, spines[1], right))
		case left == 0 && len(peers[sw.Name]) > 0:
			issues.Add(sw.Name, "未匹配到 Spine 上行")
		}
		t.Add(sw.Name, strings.Join(ports[0], ", "), strings.Join(ports[1], ", "))
	}
	return t
}

// Inferred port pairs are presentation hints only. Keep them outside the
// audit model, without an operational state or redundancy verdict.
type observedRegion struct {
	topology.Audit
	ConfiguredLinks []configuredLink `json:"configured_links,omitempty"`
}

type configuredLink struct {
	Switch     string `json:"switch"`
	Port       string `json:"port"`
	Peer       string `json:"peer"`
	RemotePort string `json:"remote_port"`
}

func configuredLinks(members []*device.Switch) []configuredLink {
	var links []configuredLink
	for name, ends := range configuredPeers(members) {
		for _, end := range ends {
			if name < end.name {
				links = append(links, configuredLink{Switch: name, Port: end.port, Peer: end.name, RemotePort: end.remote})
			}
		}
	}
	slices.SortFunc(links, func(a, b configuredLink) int {
		return cmp.Or(cmp.Compare(a.Switch, b.Switch), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Peer, b.Peer), cmp.Compare(a.RemotePort, b.RemotePort))
	})
	return links
}
