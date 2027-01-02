package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/topology"
)

func topologyScope(cmd *cobra.Command, in *fabric.Intent) (map[netip.Addr]bool, error) {
	if cmd.Name() != "topology" || in == nil {
		return nil, nil //nolint:nilnil // nil leaves other commands unrestricted, an empty scope would select no devices.
	}
	region, _ := cmd.Flags().GetString("region")
	root, _ := cmd.Flags().GetString("switch")
	scope, err := inventory.TopologyScope(in, region, root)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ncli.ErrNoData, err)
	}
	return scope, nil
}

type topologyView struct {
	matrix  bool
	all     bool
	detail  bool
	verbose bool
	sw      string
}

func newTopology(e env) *cobra.Command {
	var ff fleetReadFlags
	var region string
	var view topologyView
	var asJSON bool
	c := &cobra.Command{
		Use:   "topology",
		Short: "fabric 拓扑：spine–VTEP 连线图与单机邻居树，逐层验证每条互联（物理/邻居/配置/OSPF）与上行冗余",
		Long: "未提供意图时优先展示 LLDP 邻居，兼容 CDP。双 Spine 区域默认绘制互联图，--all 附端口和问题表。无可用邻居表时按配置推断连接，链路状态与冗余未知。\n" +
			"提供意图时，画出每个区域的 spine–VTEP 拓扑：两台 spine 为左右母线，每台 VTEP 一行，连线标出两端端口、速率与状态，故障处断开并注明最低失败层与原因；vPC 对用括号标出。\n" +
			"--switch 以一台交换机为根画出全部邻居：fabric 互联、fabric 内其他交换机（如 border 对、vPC peer）、外部设备与管理网。\n" +
			"每条互联按 端口状态 → LLDP/CDP 邻居 → 两端配置 → OSPF 邻接 逐层验证；--detail 列出逐台证据问题及故障的两端详情、原因、影响与处置建议，--all 列出全部互联的逐层结果。",
		Example: "  fabric topology\n  fabric topology --region sha2 --detail\n  fabric topology --switch SHA2-BDR02",
		RunE: ff.query(e, []evidence.Dimension{device.DimConfig, device.DimLLDP, device.DimCDP, device.DimInterfaces, device.DimOSPF, device.DimBGP, device.DimPortChannels, device.DimVPC}, func(cmd *cobra.Command, _ []string, fleet *inventory.Fleet) error {
			if fleet.Intent == nil {
				return observedTopology(cmd, e, fleet, asJSON, view)
			}
			if view.sw != "" && region == "" {
				if sw, err := fleet.Switch(view.sw); err == nil {
					region = sw.Region
				}
			}
			audits := assure.Topology(fleet, region)
			if view.sw != "" {
				audits = onlySwitch(audits, view.sw)
				if len(audits) == 0 {
					return exit(ExitError, "意图中没有交换机 %s", view.sw)
				}
			}
			if len(audits) == 0 {
				return ncli.ErrNoData
			}
			mixed := fleet.RuntimeSkewed()
			partial := mixed || fleet.ReadFailed || slices.ContainsFunc(fleet.Freshness, degradedTopologySource) || slices.ContainsFunc(audits, topologyIncomplete)
			out := e.stdout
			if asJSON {
				if err := ncli.WriteCommandResult(cmd, audits, fleet.Freshness); err != nil {
					return err
				}
				out = nil
			}
			problems := printTopology(cmd, out, audits, view, partial)
			if mixed {
				return incompleteResult("evidence_skewed", "运行证据时间跨度超过 5 分钟，请同时刷新互联两端")
			}
			if partial {
				return incompleteResult("evidence_incomplete", "拓扑证据不足，部分互联或上行冗余尚未核实")
			}
			if problems > 0 {
				return exit(ExitFindings, "")
			}
			return nil
		}),
	}
	ff.bindRead(c, false)
	c.Flags().StringVar(&region, "region", "", "只看一个区域")
	c.Flags().StringVar(&view.sw, "switch", "", "以一台交换机为根画出它的全部邻居")
	c.Flags().BoolVar(&view.detail, "detail", false, "列出逐台证据问题及故障的两端详情、原因、影响与处置建议")
	c.Flags().BoolVar(&view.matrix, "matrix", false, "附 Leaf × Spine 矩阵，无意图时显示邻接或配置推断数量")
	c.Flags().BoolVar(&view.all, "all", false, "附端口和问题表，提供意图时列出所有互联的逐层结果")
	c.Flags().BoolVarP(&view.verbose, "verbose", "v", false, "邻居树中列出管理网邻居")
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	completeSwitches(e, c, "switch")
	completeRegions(e, c, "region")
	return c
}

func observedTopology(cmd *cobra.Command, e env, f *inventory.Fleet, asJSON bool, view topologyView) error {
	if len(f.Switches) == 0 {
		return ncli.ErrNoData
	}
	root, _ := cmd.Flags().GetString("switch")
	if root != "" && len(f.Switches) != 1 {
		return exit(ExitError, "交换机名称不唯一，请进一步限定区域或设备范围")
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	restricted := e.linked || layout.Managed() || cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") ||
		cmd.Flags().Changed("region") || root != ""
	var audits []observedRegion
	for _, region := range f.Regions() {
		members := f.Members(region)
		a := observedRegion{Audit: topology.Observe(region, members, restricted)}
		if asJSON && len(a.Observed) == 0 {
			a.ConfiguredLinks = configuredLinks(members)
		}
		audits = append(audits, a)
	}
	if asJSON {
		if err := ncli.WriteCommandResult(cmd, audits, f.Freshness); err != nil {
			return err
		}
	} else {
		for _, a := range audits {
			members := f.Members(a.Region)
			printObservedDiagram(e.stdout, a.Audit, members, view)
			if view.all {
				printObservedTables(e.stdout, a.Audit, members)
			}
		}
	}
	return incompleteResult("intent_missing", "未提供意图，预期连线与冗余未知")
}

// onlySwitch keeps the links and uplinks of one switch.
func onlySwitch(audits []topology.Audit, name string) []topology.Audit {
	var out []topology.Audit
	for _, a := range audits {
		var links []topology.LinkCheck
		keep := map[string]bool{name: true}
		for _, c := range a.Links {
			if c.A.Switch == name || c.B.Switch == name {
				links = append(links, c)
				keep[c.A.Switch], keep[c.B.Switch] = true, true
			}
		}
		// The far ends' uplinks stay: a spine's tree shows each VTEP's
		// session to it and the VTEPs that lost redundancy through it.
		var ups []topology.Uplinks
		for _, u := range a.Uplinks {
			if keep[u.Switch] {
				ups = append(ups, u)
			}
		}
		if len(links) == 0 && len(ups) == 0 && !slices.Contains(a.Spines, name) && !slices.Contains(a.Unobserved, name) && !slices.ContainsFunc(a.Neighbors, func(n topology.Neighbor) bool { return n.Switch == name }) {
			continue
		}
		a.Links, a.Uplinks = links, ups
		if d, ok := a.Discovery[name]; ok {
			a.Discovery = map[string]device.Discovery{name: d}
		} else {
			a.Discovery = nil
		}
		a.VPCPairs = slices.DeleteFunc(slices.Clone(a.VPCPairs), func(p topology.VPCPair) bool {
			if !slices.Contains(p.Switches[:], name) {
				return true
			}
			keep[p.Switches[0]], keep[p.Switches[1]] = true, true
			return false
		})
		a.Neighbors = slices.DeleteFunc(slices.Clone(a.Neighbors), func(n topology.Neighbor) bool { return n.Switch != name })
		outside := func(s string) bool { return !keep[s] }
		a.Unobserved = slices.DeleteFunc(slices.Clone(a.Unobserved), outside)
		a.VTEPs = slices.DeleteFunc(slices.Clone(a.VTEPs), func(s string) bool {
			return !slices.ContainsFunc(ups, func(u topology.Uplinks) bool { return u.Switch == s })
		})
		a.Spines = slices.DeleteFunc(slices.Clone(a.Spines), outside)
		a.SpineLoads = slices.DeleteFunc(slices.Clone(a.SpineLoads), func(s topology.SpineLoad) bool { return outside(s.Switch) })
		a.Cells = maps.Clone(a.Cells)
		maps.DeleteFunc(a.Cells, func(key string, _ topology.State) bool {
			v, sp, _ := strings.Cut(key, "|")
			return v != name && sp != name
		})
		a.Unmeshed = slices.DeleteFunc(slices.Clone(a.Unmeshed), func(key string) bool {
			v, sp, _ := strings.Cut(key, " ↔ ")
			return v != name && sp != name
		})
		out = append(out, a)
	}
	return out
}

func verdictMark(v topology.Verdict) string {
	switch v {
	case topology.VerdictOK:
		return "✓"
	case topology.VerdictFail:
		return "✗"
	case topology.VerdictUnknown:
		return "?"
	default:
		return "?"
	}
}

func layerLine(c topology.LinkCheck) string {
	parts := make([]string, 0, len(c.Layers))
	for _, p := range c.Layers {
		parts = append(parts, p.Layer.String()+" "+verdictMark(p.Verdict))
	}
	return strings.Join(parts, " │ ")
}

func degradedTopologySource(f cache.Freshness) bool {
	return f.Failure != "" || len(f.Stale) != 0 || inventory.DegradedReceipt(f.Receipt)
}

func topologyIncomplete(a topology.Audit) bool {
	for _, d := range a.Discovery {
		if len(d.Conflicts) > 0 {
			return true
		}
	}
	if len(a.Unobserved) > 0 || len(a.Links) == 0 {
		return true
	}
	for _, c := range a.Links {
		if !c.Healthy() && c.Diagnosis == nil {
			return true
		}
	}
	return slices.ContainsFunc(a.Uplinks, func(u topology.Uplinks) bool { return u.Redundancy == topology.RedundancyUnknown })
}

// printTopology writes the audits and returns the number of problems.
func printTopology(cmd *cobra.Command, w io.Writer, audits []topology.Audit, view topologyView, partial bool) int {
	problems := 0
	var next []string
	var firstFault string
	for _, a := range audits {
		printDiscoveryConflicts(w, a)
		faults, risk := a.Faults(), a.AtRisk()
		asym := a.Asymmetric()
		problems += len(faults) + len(risk) + len(a.Unobserved) + len(asym)
		if w == nil {
			continue
		}
		if view.sw != "" {
			_ = term.Printf(w, "区域 %s\n", a.Region)
			printSwitchTree(w, a, view.sw, view.verbose)
		} else {
			printTopologySummary(w, a, len(faults), risk)
			printRegionDiagram(w, a)
		}
		if len(a.Unobserved) > 0 && view.sw == "" {
			_ = term.Printf(w, "  ⚠ 快照中没有 %d 台意图交换机，其互联无法验证：%s\n", len(a.Unobserved), strings.Join(a.Unobserved, "、"))
		}
		if view.detail || view.sw != "" {
			printTopologyDetail(w, a, view.sw, faults, risk, asym)
		}
		if view.all {
			printLinks(w, a, view.sw)
		}
		if view.matrix {
			printMatrix(w, a)
		}
		_ = term.Printf(w, "\n")
		for _, c := range faults {
			name := vtepEnd(a, c)
			firstFault = cmp.Or(firstFault, name)
			next = appendUnique(next, nextCommand(cmd, "switch show", name))
		}
	}
	if w == nil {
		return problems
	}
	if problems == 0 && !partial {
		_ = term.Printf(w, "全部互联逐层验证通过，每台 VTEP 都保持完整的上行冗余。\n")
	}
	if len(next) > 0 && view.sw == "" {
		next = next[:min(len(next), 2)]
		if !view.detail {
			args := []string{"--detail"}
			if region, _ := cmd.Flags().GetString("region"); region != "" {
				args = append(args, "--region", region)
			}
			next = append(next, nextCommand(cmd, "topology", args...))
		}
		next = append(next, nextCommand(cmd, "topology", "--switch", firstFault))
		printNextCommands(w, next...)
	}
	return problems
}

func printTopologyDetail(w io.Writer, a topology.Audit, sw string, faults []topology.LinkCheck, risk, asym []topology.Uplinks) {
	impact := impactOf(a)
	if len(faults) > 0 {
		_ = term.Printf(w, "  故障详情：\n")
	}
	for i, c := range faults {
		printFault(w, i+1, c, impact)
	}
	if len(asym) > 0 {
		_ = term.Printf(w, "  上行速率不一致（ECMP 按条数均分流量，低速链路先拥塞）：\n")
		for _, u := range asym {
			_ = term.Printf(w, "    %s：%s\n", u.Switch, strings.Join(u.Speeds, " / "))
		}
	}
	if slices.Contains(a.Spines, sw) {
		printSpineRisk(w, sw, risk)
		return
	}
	if len(risk) > 0 {
		_ = term.Printf(w, "  上行冗余不足：\n")
		for _, u := range risk {
			_ = term.Printf(w, "    %s %s：健康上行 %d/%d，可达 spine %s%s\n", u.Redundancy, u.Switch, u.Healthy, u.Declared,
				term.Dash(strings.Join(u.Spines, "、")), lostSuffix(u))
		}
	}
}

func printTopologySummary(w io.Writer, a topology.Audit, faults int, risk []topology.Uplinks) {
	counts := map[topology.Redundancy]int{}
	for _, u := range a.Uplinks {
		counts[u.Redundancy]++
	}
	at := counts[topology.RedundancyDegraded] + counts[topology.RedundancySinglePath] + counts[topology.RedundancyIsolated]
	_ = term.Printf(w, "区域 %s ── spine %d · VTEP %d · 互联 %d（故障 %d）· 冗余不足 %d · 上行速率不对称 %d\n",
		a.Region, len(a.Spines), len(a.Uplinks), len(a.Links), faults, at, len(a.Asymmetric()))
	_ = risk
}

func printFault(w io.Writer, n int, c topology.LinkCheck, impact map[string]string) {
	d := c.Diagnosis
	_ = term.Printf(w, "  %d. [%s] %s\n", n, d.Fault, c.Name)
	_ = term.Printf(w, "     两端：%s %s ↔ %s %s\n", c.Ends[0].Switch, c.Ends[0].Describe(), c.Ends[1].Switch, c.Ends[1].Describe())
	_ = term.Printf(w, "     原因：%s\n", d.Cause)
	for _, end := range []string{c.A.Switch, c.B.Switch} {
		if s, ok := impact[end]; ok {
			_ = term.Printf(w, "     影响：%s\n", s)
		}
	}
	_ = term.Printf(w, "     建议：%s\n", d.Hint)
	_ = term.Printf(w, "     逐层：%s\n", layerLine(c))
}

// impactOf describes, per VTEP at risk, what is left of its uplinks.
func impactOf(a topology.Audit) map[string]string {
	out := map[string]string{}
	for _, u := range a.Uplinks {
		if !u.Redundancy.AtRisk() {
			continue
		}
		s := fmt.Sprintf("%s %s，健康上行 %d/%d", u.Switch, u.Redundancy, u.Healthy, u.Declared)
		if len(u.Spines) > 0 {
			s += "，仅剩 " + strings.Join(u.Spines, "、")
		}
		if u.Redundancy == topology.RedundancySinglePath {
			s += "；再断一条将与 fabric 失联"
		}
		out[u.Switch] = s
	}
	return out
}

func lostSuffix(u topology.Uplinks) string {
	if len(u.Lost) == 0 {
		return ""
	}
	return "，失去 " + strings.Join(u.Lost, "、")
}

func vtepEnd(a topology.Audit, c topology.LinkCheck) string {
	for _, u := range a.Uplinks {
		if u.Switch == c.A.Switch || u.Switch == c.B.Switch {
			return u.Switch
		}
	}
	return c.A.Switch
}

func appendUnique(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

func printLinks(w io.Writer, a topology.Audit, local string) {
	t := newTopologyTable("本端", "层", "地址", "状态", "速率", "MTU", "对端", "对端地址", "对端状态", "物理", "邻居", "配置", "路由", "说明")
	for _, c := range a.Links {
		x, y := c.Ends[0], c.Ends[1]
		if local != "" && y.Switch == local {
			x, y = y, x
		}
		note := ""
		if c.Diagnosis != nil {
			note = c.Diagnosis.Cause
		}
		t.Add(x.Switch+" "+x.Interface, x.Layer, x.Address, endState(x), x.Speed, mtu(x.MTU),
			y.Switch+" "+y.Interface, y.Address, endState(y),
			verdictMark(c.Probe(topology.LayerPhysical).Verdict), verdictMark(c.Probe(topology.LayerNeighbor).Verdict),
			verdictMark(c.Probe(topology.LayerConfig).Verdict), verdictMark(c.Probe(topology.LayerRouting).Verdict), note)
	}
	_ = term.Printf(w, "  互联明细：\n")
	t.render(w, "    ")
}

func endState(x topology.End) string {
	if x.Status == "" {
		return "?"
	}
	if !x.Up && x.Reason != "" {
		return x.Status + "（" + x.Reason + "）"
	}
	return x.Status
}

func mtu(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

func printMatrix(w io.Writer, a topology.Audit) {
	links := uplinkIndex(a)
	header := append([]string{"VTEP"}, a.Spines...)
	header = append(header, "上行", "冗余")
	t := newTopologyTable(header...)
	ups := map[string]topology.Uplinks{}
	for _, u := range a.Uplinks {
		ups[u.Switch] = u
	}
	for _, v := range a.VTEPs {
		row := []string{v}
		for _, sp := range a.Spines {
			st, ok := a.Cells[v+"|"+sp]
			row = append(row, cell(st, ok, links[uplinkKey{v, sp}]))
		}
		u := ups[v]
		row = append(row, fmt.Sprintf("%d/%d", u.Healthy, u.Declared), u.Redundancy.String())
		t.Add(row...)
	}
	_ = term.Printf(w, "  leaf × spine 矩阵（✓ 逐层通过  ✗ 缺失或故障  ≠ 错接  + 未声明  ? 未知  · 无互联）：\n")
	t.render(w, "    ")
}

func renderIndented(w io.Writer, t *term.Table, indent string) {
	var b strings.Builder
	_, _ = t.Render(&b, 0)
	for line := range strings.SplitSeq(strings.TrimRight(b.String(), "\n"), "\n") {
		_, _ = io.WriteString(w, indent+line+"\n")
	}
}

func cell(s topology.State, ok bool, links []topology.LinkCheck) string {
	switch {
	case !ok:
		return "·"
	case s == topology.StateOK || s == topology.StateUnknown:
		unknown := len(links) == 0 || s == topology.StateUnknown
		for _, link := range links {
			if link.Diagnosis != nil {
				return "✗"
			}
			unknown = unknown || !link.Healthy()
		}
		if unknown {
			return "?"
		}
		return "✓"
	case s == topology.StateMissing:
		return "✗"
	case s == topology.StateMiscabled:
		return "≠"
	case s == topology.StateUndeclared:
		return "+"
	default:
		return "?"
	}
}

// printSpineRisk splits, for one spine, the VTEPs at risk into those that
// lost it and those that now depend on it alone: reloading the spine
// would cut the latter off.
func printSpineRisk(w io.Writer, spine string, risk []topology.Uplinks) {
	var lost, alone []string
	for _, u := range risk {
		switch {
		case slices.Contains(u.Lost, spine):
			lost = append(lost, u.Switch)
		case len(u.Spines) == 1 && u.Spines[0] == spine:
			alone = append(alone, u.Switch)
		}
	}
	if len(lost) > 0 {
		_ = term.Printf(w, "  失去到本机上行的 VTEP：%s\n", strings.Join(lost, "、"))
	}
	if len(alone) > 0 {
		_ = term.Printf(w, "  ⚠ 仅剩本机一条上行的 VTEP：%s——本机重启或维护前须先恢复它们的另一条上行\n", strings.Join(alone, "、"))
	}
}
