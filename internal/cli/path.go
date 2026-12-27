package cli

import (
	"errors"
	"fmt"
	"io"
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
			"然后逐跳验证：接入端口与 VLAN 放行 → L2VNI/网关 SVI/L3VNI → 入口 VTEP 的 EVPN 路由与下一跳 → NVE 对端 → 两端上行与 ECMP → 目的端口，回程同样验证。\n" +
			"路径完整时退出码为 0。",
		Example: "  fabric path 10.150.93.71 10.150.99.193\n  fabric path e43d.1a1b.d556 10.248.8.10",
		Args: cobra.MatchAll(cobra.ExactArgs(2), func(_ *cobra.Command, args []string) error {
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
			t, err := assure.PathFabric(fleet).TraceIn(args[0], args[1], src, dst)
			switch {
			case errors.Is(err, reach.ErrIncomplete), errors.Is(err, reach.ErrAmbiguous), errors.Is(err, reach.ErrNotFound):
				reason, code := "endpoint_incomplete", ExitIncomplete
				if errors.Is(err, reach.ErrAmbiguous) {
					reason = "endpoint_ambiguous"
				}
				if errors.Is(err, reach.ErrNotFound) {
					reason, code = "endpoint_not_found", ExitFindings
				}
				if asJSON {
					if err := ncli.WriteCommandResult(cmd, map[string]string{"code": reason, "source": args[0], "destination": args[1], "detail": err.Error()}, fleet.Freshness); err != nil {
						return err
					}
					return exit(code, "")
				}
				return exit(code, "%v；可用 fabric locate 查看", err)
			case err != nil:
				return err
			}
			if asJSON {
				if err := ncli.WriteCommandResult(cmd, t, fleet.Freshness); err != nil {
					return err
				}
			} else {
				printTrace(e.stdout, t)
			}
			if t.Verdict == topology.VerdictUnknown {
				return exit(ExitIncomplete, "")
			}
			if t.Verdict != topology.VerdictOK {
				return exit(ExitFindings, "")
			}
			return nil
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
		core = fmt.Sprintf("══ %s ══▶ %s（ECMP %d）══▶", seg, strings.Join(t.Spines, " | "), len(t.Spines))
	}
	switch {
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
		_ = term.Printf(w, "结论：✗ 不通，断点在「%s %s」：%s\n", t.Break.Direction, t.Break.Step, t.Break.Evidence)
		if t.Break.Hint != "" {
			_ = term.Printf(w, "建议：%s\n", t.Break.Hint)
		}
	case t.Verdict == topology.VerdictUnknown:
		_ = term.Printf(w, "结论：? 已验证的各跳正常，但有证据未采集（见 ? 项），不能确认互通\n")
	default:
		_ = term.Printf(w, "结论：✓ 双向转发路径完整（%s）\n", t.Mode)
	}
	_ = term.Printf(w, "注意：路径验证基于采集时的控制面与转发表；MTU 只按配置判断（network-qos 设定的二层口 MTU 未采集），不包含 ACL 与防火墙策略（firemon 可补充）。\n")
}
