package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/topology"
)

// Keep diagram evidence separate from audited links. The endpoints always
// face from the VTEP towards its spine, regardless of which end reported it.
type observedWire struct {
	local, remote string
	conflict      bool
	leaf, spine   topology.Neighbor
}

type observedRow struct {
	sides [2][]observedWire
	mark  string
}

func printObservedDiagram(w io.Writer, a topology.Audit, members []*device.Switch, view topologyView) {
	var spines, leaves []string
	domains := map[int][]string{}
	rows := map[string]*observedRow{}
	for _, sw := range members {
		if sw.Role == fabric.RoleSpine {
			spines = append(spines, sw.Name)
			continue
		}
		leaves = append(leaves, sw.Name)
		rows[sw.Name] = &observedRow{}
		if sw.Configured() && sw.Config.VPC != nil && sw.Config.VPC.ID > 0 {
			id := sw.Config.VPC.ID
			domains[id] = append(domains[id], sw.Name)
		}
	}
	_ = term.Printf(w, "\n区域 %s ── Spine %d · Leaf / Border %d · 冗余未知\n", a.Region, len(spines), len(leaves))
	printDiscoveryConflicts(w, a)
	dual := len(spines) == 2 && len(leaves) > 0 && len(rows) == len(leaves) && spines[0] != spines[1] && rows[spines[0]] == nil && rows[spines[1]] == nil
	if !dual {
		spines = nil
	}
	inferred := len(a.Observed) == 0
	var others []topology.Neighbor
	if inferred && len(members) == 1 {
		drawLocalPorts(w, members[0])
		return
	}
	if inferred {
		_ = term.Printf(w, "  配置推断 · 无可用邻居表，链路状态未知   ┄ 同一 /30 或 /31   ? 未匹配\n")
		others = configuredWires(members, spines, rows)
	} else {
		_ = term.Printf(w, "  %s 实测 · 邻居表 %d/%d 台   ━ 双向 up   ┄ 单侧或状态未知   ✗ down\n", strings.ToUpper(a.Source), len(a.Observed), len(members))
		others = observedWires(a.Neighbors, spines, rows)
	}
	if dual {
		leaves = pairRows(leaves, domains, rows)
		drawUplinks(w, spines, leaves, rows, inferred)
		if view.matrix {
			drawObservedMatrix(w, spines, leaves, rows, inferred)
		}
	} else if view.matrix {
		_ = term.Printf(w, "  当前范围不满足双 Spine 布局，无法绘制矩阵。\n")
	}
	drawOtherNeighbors(w, members, others, dual, inferred, view.verbose || view.detail)
}

func pairRows(leaves []string, domains map[int][]string, rows map[string]*observedRow) []string {
	paired := map[string]string{}
	for id, pair := range domains {
		if len(pair) != 2 {
			continue
		}
		paired[pair[0]] = pair[1]
		rows[pair[0]].mark = fmt.Sprintf("┐ vPC %d", id)
		rows[pair[1]].mark = "┘"
	}
	var ordered []string
	for _, v := range leaves {
		if rows[v].mark == "┘" {
			continue
		}
		ordered = append(ordered, v)
		if peer := paired[v]; peer != "" {
			ordered = append(ordered, peer)
		}
	}
	return ordered
}

func configuredWires(members []*device.Switch, spines []string, rows map[string]*observedRow) []topology.Neighbor {
	peers := configuredPeers(members)
	var other []topology.Neighbor
	for _, sw := range members {
		for _, end := range peers[sw.Name] {
			if i := slices.Index(spines, end.name); i >= 0 && rows[sw.Name] != nil {
				side := &rows[sw.Name].sides[i]
				*side = append(*side, observedWire{local: end.port, remote: end.remote})
				continue
			}
			if len(spines) > 0 && (slices.Contains(spines, sw.Name) && rows[end.name] != nil || sw.Name >= end.name) {
				continue
			}
			other = append(other, topology.Neighbor{Switch: sw.Name, Port: end.port, Device: end.name, RemotePort: end.remote})
		}
	}
	slices.SortFunc(other, func(x, y topology.Neighbor) int {
		return cmp.Or(strings.Compare(x.Switch, y.Switch), device.ComparePorts(x.Port, y.Port))
	})
	return other
}

func observedWires(neighbors []topology.Neighbor, spines []string, rows map[string]*observedRow) []topology.Neighbor {
	type endpoint struct{ sw, port string }
	peers := map[endpoint]endpoint{}
	conflicts := map[endpoint]bool{}
	record := func(x, y endpoint) {
		if prev, ok := peers[x]; ok && prev != y {
			conflicts[x] = true
		}
		peers[x] = y
	}
	for _, n := range neighbors {
		if n.Redacted || n.Device == "" {
			continue
		}
		a, b := endpoint{n.Switch, n.Port}, endpoint{n.Device, n.RemotePort}
		record(a, b)
		record(b, a)
	}
	var other []topology.Neighbor
	for _, n := range neighbors {
		v, sp, l, r := n.Switch, n.Device, n.Port, n.RemotePort
		reverse := slices.Contains(spines, v)
		if reverse {
			v, sp, l, r = sp, v, r, l
		}
		i := slices.Index(spines, sp)
		if n.Redacted || n.Device == "" || i < 0 || rows[v] == nil || strings.HasPrefix(strings.ToLower(l), "mgmt") || strings.HasPrefix(strings.ToLower(r), "mgmt") {
			other = append(other, n)
			continue
		}
		side := &rows[v].sides[i]
		j := slices.IndexFunc(*side, func(x observedWire) bool { return x.local == l && x.remote == r })
		if j < 0 {
			j = len(*side)
			*side = append(*side, observedWire{local: l, remote: r, conflict: conflicts[endpoint{v, l}] || conflicts[endpoint{sp, r}]})
		}
		if reverse {
			(*side)[j].spine = n
		} else {
			(*side)[j].leaf = n
		}
	}
	return other
}

func (x observedWire) speed() string {
	return cmp.Or(bareSpeed(x.leaf.Speed), bareSpeed(x.spine.Speed))
}

func (x observedWire) glyph(inferred bool) string {
	if inferred {
		return strings.Repeat("┄", lineWidth)
	}
	a, b := x.leaf, x.spine
	switch {
	case x.conflict:
		return center("邻接冲突", "╌", lineWidth)
	case a.LocalState == "down" || b.LocalState == "down":
		return center("✗ down", "╌", lineWidth)
	case a.Speed != "" && b.Speed != "" && bareSpeed(a.Speed) != bareSpeed(b.Speed):
		return center("速率冲突", "╌", lineWidth)
	case a.LocalState == "up" && b.LocalState == "up":
		return center(cmp.Or(x.speed(), "up"), "━", lineWidth)
	default:
		return center(cmp.Or(x.speed(), "?"), "┄", lineWidth)
	}
}

func drawUplinks(w io.Writer, spines, leaves []string, rows map[string]*observedRow, inferred bool) {
	var counts [2]int
	nameW := 10
	for _, v := range leaves {
		nameW = max(nameW, term.Width(v))
		for i, side := range rows[v].sides {
			counts[i] += len(side)
			slices.SortFunc(side, func(a, b observedWire) int {
				return cmp.Or(device.ComparePorts(a.local, b.local), device.ComparePorts(a.remote, b.remote))
			})
		}
	}
	head := func(i int) string { return fmt.Sprintf("%s（下联 %d）", spines[i], counts[i]) }
	printBuses(w, head(0), head(1), 2*sideWidth+nameW+4, func() {
		for _, v := range leaves {
			row := rows[v]
			left, right := row.sides[0], row.sides[1]
			note := row.mark
			if note != "" {
				note = " " + note
			}
			if len(left) == 1 && len(right) == 1 {
				l, r := left[0].speed(), right[0].speed()
				if l != "" && r != "" && l != r {
					note += "  ← 速率不对称 " + l + "/" + r
				}
			}
			if len(left) != len(right) {
				note += fmt.Sprintf("  ← 上行数量不对称 %d/%d", len(left), len(right))
			}
			for i := range max(1, len(left), len(right)) {
				name := v
				if i > 0 {
					name = "└─"
					note = ""
				}
				_ = term.Printf(w, "  %s  %s  %s%s\n", drawSide(left, i, false, inferred), pad(name, nameW), drawSide(right, i, true, inferred), note)
			}
		}
	})
}

// Counts are observations or configuration matches, never health verdicts.
func drawObservedMatrix(w io.Writer, spines, leaves []string, rows map[string]*observedRow, inferred bool) {
	label := "邻接记录"
	if inferred {
		label = "配置推断"
	}
	_ = term.Printf(w, "  Leaf × Spine · %s数量（? 未匹配，≠ 邻接冲突）\n", label)
	t := newTopologyTable("Leaf / Border", spines[0], spines[1])
	count := func(links []observedWire) string {
		if len(links) == 0 {
			return "?"
		}
		if slices.ContainsFunc(links, func(l observedWire) bool { return l.conflict }) {
			return "≠"
		}
		return fmt.Sprint(len(links))
	}
	for _, v := range leaves {
		sides := rows[v].sides
		t.Add(v, count(sides[0]), count(sides[1]))
	}
	t.render(w, "  ")
}

func drawSide(side []observedWire, i int, right, inferred bool) string {
	if i >= len(side) {
		blank := strings.Repeat(" ", sideWidth)
		if i == 0 {
			blank = center("?", " ", sideWidth)
		}
		if right {
			return blank + "┃"
		}
		return "┃" + blank
	}
	x := side[i]
	local, remote := shortPort(x.local), shortPort(x.remote)
	if right {
		return padLeft(local, diagramPortW) + " " + x.glyph(inferred) + " " + pad(remote, diagramPortW) + "┫"
	}
	return "┣" + padLeft(remote, diagramPortW) + " " + x.glyph(inferred) + " " + pad(local, diagramPortW)
}

func drawOtherNeighbors(w io.Writer, members []*device.Switch, others []topology.Neighbor, dual, inferred, verbose bool) {
	trees := map[string]*switchTree{}
	mgmt := map[string]int{}
	for _, n := range others {
		if trees[n.Switch] == nil {
			trees[n.Switch] = &switchTree{}
		}
		t := trees[n.Switch]
		if !verbose && strings.HasPrefix(strings.ToLower(n.Port), "mgmt") {
			mgmt[n.Switch]++
			continue
		}
		far := cmp.Or(n.Device, n.Chassis, "身份未知") + " " + shortPort(n.RemotePort)
		if n.Redacted {
			far = "远端身份已隐藏"
		}
		glyph := center(cmp.Or(bareSpeed(n.Speed), n.LocalState, "?"), "┄", lineWidth)
		if n.LocalState == "down" {
			glyph = center("✗ down", "╌", lineWidth)
		}
		if inferred {
			glyph = strings.Repeat("┄", lineWidth)
		}
		t.branches = append(t.branches, branch{port: shortPort(n.Port), glyph: glyph, far: far, kind: strings.ToUpper(n.Protocol), note: n.LocalState})
	}
	empty := 0
	for _, sw := range members {
		t := trees[sw.Name]
		if t == nil {
			if !dual && !verbose && len(members) > 3 {
				empty++
			} else if !dual {
				_ = term.Printf(w, "  %s  ·  无可展示的邻接\n", sw.Name)
			}
			continue
		}
		if count := mgmt[sw.Name]; count > 0 {
			t.branches = append(t.branches, branch{port: "mgmt0", far: fmt.Sprintf("%d 个管理网邻居", count), note: "-v 展开"})
		}
		_ = term.Printf(w, "  %s\n", sw.Name)
		t.render(w)
	}
	if empty > 0 {
		_ = term.Printf(w, "  %d 台无可展示的邻接，使用 --detail 查看设备名。\n", empty)
	}
}

// A single-switch selection must not read other devices to infer peers.
func drawLocalPorts(w io.Writer, sw *device.Switch) {
	_ = term.Printf(w, "  %s · 无可用邻居表，仅显示本机点对点端口配置，状态未知\n", sw.Name)
	var t switchTree
	if sw.Configured() {
		for name, p := range sw.Config.Interfaces {
			if addr, ok := diagramPrefix(p); ok {
				t.branches = append(t.branches, branch{port: shortPort(name), glyph: center("?", "┄", lineWidth), far: "对端未知", note: fmt.Sprintf("本端 /%d", addr.Bits())})
			}
		}
	}
	if len(t.branches) == 0 {
		_ = term.Printf(w, "  └── 未找到可展示的 /30 或 /31 端口\n")
		return
	}
	slices.SortFunc(t.branches, func(a, b branch) int { return device.ComparePorts(a.port, b.port) })
	t.render(w)
}

func printDiscoveryConflicts(w io.Writer, a topology.Audit) {
	for _, name := range slices.Sorted(maps.Keys(a.Discovery)) {
		if ports := a.Discovery[name].Conflicts; len(ports) > 0 {
			_ = term.Printf(w, "  待核  %s  邻居证据冲突  %s\n", name, strings.Join(ports, "、"))
		}
	}
}
