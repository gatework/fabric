package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/endpoint"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/topology"
)

func newPath(e env) *cobra.Command {
	var ff fleetReadFlags
	var src, dst endpoint.Scope
	var srcVLAN, dstVLAN, srcVNI, dstVNI string
	var asJSON bool
	c := &cobra.Command{
		Use:   "path 源 目的",
		Short: "路径追踪：两个终端（MAC 或 IP）之间的 fabric 转发路径，双向逐跳验证并指出断点",
		Long: "定位两端所在 VTEP、端口、VLAN 与 VNI，判断二层桥接（同一 L2VNI）、三层路由（同一 VRF，经 anycast 网关与 L3VNI）或跨 VRF；\n" +
			"然后逐跳验证：接入端口与 VLAN 放行 → L2VNI/网关 SVI/L3VNI → 入口 VTEP 的 EVPN 路由与下一跳 → NVE 对端 → 两端共同健康上联 → 目的端口，回程同样验证。\n" +
			"模型内全部检查通过时退出码为 0。实际选路与转发需单独核验。",
		Example: "  fabric path 10.150.93.71 10.150.99.193 --fabric dc1\n  fabric path e43d.1a1b.d556 10.248.8.10 --src-fabric dc1 --dst-fabric dc2",
		Args: cobra.MatchAll(exactOperands(2), func(_ *cobra.Command, args []string) error {
			var err error
			src, err = app.LocationScope(args[0], src.Region, src.VRF, srcVLAN, srcVNI)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			dst, err = app.LocationScope(args[1], dst.Region, dst.VRF, dstVLAN, dstVNI)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			return nil
		}),
		RunE: ff.query(e, nil, func(cmd *cobra.Command, args []string, fleet *inventory.Fleet) error {
			return renderPath(cmd, e, args, fleet, src, dst, asJSON)
		}),
	}
	ff.bindRead(c, false)
	ncli.SetResultSchema(c, "fabric.path.v2")
	c.Flags().StringVar(&src.Region, "src-region", "", "源区域")
	c.Flags().StringVar(&dst.Region, "dst-region", "", "目的区域")
	c.Flags().StringVar(&src.VRF, "src-vrf", "", "源 VRF")
	c.Flags().StringVar(&dst.VRF, "dst-vrf", "", "目的 VRF")
	c.Flags().StringVar(&srcVLAN, "src-vlan", "", "源 VLAN")
	c.Flags().StringVar(&dstVLAN, "dst-vlan", "", "目的 VLAN")
	c.Flags().StringVar(&srcVNI, "src-vni", "", "源 VNI")
	c.Flags().StringVar(&dstVNI, "dst-vni", "", "目的 VNI")
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	return c
}

func renderPath(cmd *cobra.Command, e env, args []string, fleet *inventory.Fleet, src, dst endpoint.Scope, asJSON bool) error {
	degraded := fleet.ReadFailed || fleet.RuntimeSkewed() || slices.ContainsFunc(fleet.Freshness, degradedLocationSource)
	if !asJSON {
		if err := resolvePathDomains(e, fleet, args, &src, &dst); err != nil {
			return err
		}
	}
	t, err := assure.PathFabric(fleet).TraceIn(args[0], args[1], src, dst)
	switch {
	case errors.Is(err, reach.ErrIncomplete), errors.Is(err, reach.ErrAmbiguous), errors.Is(err, reach.ErrNotFound):
		reason, code := "endpoint_incomplete", ExitIncomplete
		if errors.Is(err, reach.ErrAmbiguous) {
			reason = "endpoint_ambiguous"
		}
		if errors.Is(err, reach.ErrNotFound) && !degraded {
			reason, code = "endpoint_not_found", ExitFindings
		}
		if asJSON {
			if err := ncli.WriteCommandResult(cmd, map[string]string{"code": reason, "source": args[0], "destination": args[1], "detail": err.Error()}, fleet.Freshness); err != nil {
				return err
			}
			return exit(code, "")
		}
		message := map[string]string{"endpoint_incomplete": "端点证据不完整，路径待核", "endpoint_ambiguous": "端点匹配多个转发域，请限定区域、VRF 或 VLAN", "endpoint_not_found": "未找到端点记录"}[reason]
		if err := term.Printf(e.stdout, "%s  %s → %s\n", message, term.SingleLine(args[0]), term.SingleLine(args[1])); err != nil {
			return err
		}
		return exit(code, "下一步  %s\n        %s", locateCommand(cmd, args[0], src), locateCommand(cmd, args[1], dst))
	case err != nil:
		return err
	}
	if degraded || t.Verdict == topology.VerdictOK && slices.ContainsFunc(fleet.Freshness, degradedTopologySource) {
		t.Break = nil
		t.Verdict, t.VerdictCode = topology.VerdictUnknown, topology.VerdictUnknown.Code()
		t.Hops = append(t.Hops, reach.Hop{Direction: "全程", Step: "证据复核", Verdict: topology.VerdictUnknown, Evidence: "证据缺失、过期、回退或运行表采样跨度过大"})
	}
	if asJSON {
		if err := ncli.WriteCommandResult(cmd, t, fleet.Freshness); err != nil {
			return err
		}
	} else {
		detail, _ := cmd.Flags().GetBool("detail")
		if !detail && len(t.Hops) > 5 {
			_ = term.Printf(e.stdout, "路径检查  %s  共 %d 步，使用 --detail 查看全部检查\n", workflowText(t.VerdictCode), len(t.Hops))
			t.Hops = traceHighlights(t.Hops)
		}
		printTrace(e.stdout, t)
	}
	if t.Verdict == topology.VerdictUnknown {
		return exit(ExitIncomplete, "")
	}
	if t.Verdict != topology.VerdictOK {
		return exit(ExitFindings, "")
	}
	return nil
}

func endLabel(x reach.End) string {
	s := x.Query
	if x.IP != "" && x.IP != x.Query {
		s += " " + x.IP
	}
	if string(x.MAC) != x.Query {
		s += "（" + string(x.MAC) + "）"
	}
	return s
}

func printTrace(w io.Writer, t reach.Trace) {
	a, b := t.From, t.To
	seg := fmt.Sprintf("VNI %d", a.VNI)
	if t.Mode == reach.ModeRouted {
		seg = fmt.Sprintf("L3VNI %d（VRF %s）", t.L3VNI, a.VRF)
	}
	core := "══ " + seg + " ══▶"
	if len(t.Spines) > 0 {
		core = fmt.Sprintf("══ %s ══▶ %s（候选 %d）══▶", seg, strings.Join(t.Spines, " | "), len(t.Spines))
	}
	switch {
	case t.BranchSummary != nil:
		header := *t.BranchSummary
		if t.Verdict != header.Verdict {
			header = t.Hops[len(t.Hops)-1]
		}
		_ = term.Printf(w, "%s [%s] → %s [%s]  %s · %s\n", endLabel(a), a.Region, endLabel(b), b.Region, header.Step, header.Evidence)
	case a.Region != b.Region:
		_ = term.Printf(w, "%s [%s/%s]  ?  [%s/%s] %s\n", endLabel(a), a.Region, a.Switch, b.Region, b.Switch, endLabel(b))
	case t.Mode == reach.ModeLocal || a.Switch == b.Switch:
		_ = term.Printf(w, "%s ─ %s ─ [%s] ─ %s ─ %s\n", endLabel(a), shortPort(a.Port), a.Switch, shortPort(b.Port), endLabel(b))
	default:
		_ = term.Printf(w, "%s ─ %s ─ [%s] %s [%s] ─ %s ─ %s\n", endLabel(a), shortPort(a.Port), a.Switch, core, b.Switch, shortPort(b.Port), endLabel(b))
	}
	_ = term.Printf(w, "模式：%s；源 VLAN %d / VNI %d / VRF %s，目的 VLAN %d / VNI %d / VRF %s\n\n", t.Mode,
		a.VLAN, a.VNI, term.Dash(a.VRF), b.VLAN, b.VNI, term.Dash(b.VRF))
	tbl := term.NewTable("", "方向", "检查", "结果")
	for _, h := range t.Hops {
		ev := h.Evidence
		switch {
		case h.Hint != "" && h.Verdict != topology.VerdictOK:
			ev += " → " + h.Hint
		case h.Hint != "":
			ev += " ⚠ " + h.Hint
		}
		tbl.Add(verdictMark(h.Verdict), h.Direction, h.Step, ev)
	}
	renderIndented(w, tbl, "  ")
	_ = term.Printf(w, "\n")
	switch {
	case t.Break != nil:
		_ = term.Printf(w, "结论：✗ 发现异常，首个失败检查在「%s %s」：%s\n", t.Break.Direction, t.Break.Step, t.Break.Evidence)
		if t.Break.Hint != "" {
			_ = term.Printf(w, "建议：%s\n", t.Break.Hint)
		}
	case t.Verdict == topology.VerdictUnknown:
		_ = term.Printf(w, "结论：? 部分环节尚未核实（见 ? 项），不能确认互通\n")
	default:
		_ = term.Printf(w, "结论：✓ 双向路径模型内检查通过（%s）\n", t.Mode)
	}
	_ = term.Printf(w, "范围  基于接入、L2RIB 与拓扑证据。未核实实际选路、硬件转发及 ACL 和防火墙策略。MTU 仅核对配置。\n")
}

// Retain the last step for the overall branch or evidence downgrade.
func traceHighlights(hops []reach.Hop) []reach.Hop {
	var highlights []reach.Hop
	for _, h := range hops[:len(hops)-1] {
		if h.Verdict != topology.VerdictOK || h.Hint != "" {
			highlights = append(highlights, h)
			if len(highlights) == 4 {
				break
			}
		}
	}
	return append(highlights, hops[len(hops)-1])
}

func selectDomain(e env, res endpoint.GroupedResult, scope endpoint.Scope) (endpoint.Scope, bool, error) {
	if len(res.Groups) < 2 || len(res.Groups) > 12 || e.linked || e.operatorNetwork != "" || !interactiveTerminal(e) {
		return scope, false, nil
	}
	for i, g := range res.Groups {
		if err := term.Printf(e.stderr, "  %d  %s  %s  VRF %s  VNI %d  VLAN %d\n", i+1, term.SingleLine(res.Query), term.SingleLine(g.Region), term.SingleLine(g.VRF), g.VNI, g.VLAN); err != nil {
			return scope, false, err
		}
	}
	n, err := promptSelection(e, len(res.Groups))
	if n == 0 || err != nil {
		return scope, false, err
	}
	g := res.Groups[n-1]
	scope.Region, scope.VRF, scope.VNI = g.Region, g.VRF, g.VNI
	if g.VNI == 0 {
		scope.VLAN = g.VLAN
	}
	return scope, true, nil
}

func resolvePathDomains(e env, fleet *inventory.Fleet, args []string, src, dst *endpoint.Scope) error {
	if e.linked || e.operatorNetwork != "" || !interactiveTerminal(e) {
		return nil
	}
	index := assure.Endpoints(fleet)
	for i, scope := range []*endpoint.Scope{src, dst} {
		if _, err := groupedLocation(e, index, args[i], scope, false); err != nil {
			return err
		}
	}
	return nil
}
