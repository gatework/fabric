package cli

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric/internal/app"

	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/endpoint"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/report"
	"github.com/gatework/fabric/internal/status"
)

func newStatus(e env) *cobra.Command {
	var ff fleetReadFlags
	var basePath, region string
	var threshold assess.Severity
	var verbose, asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "全网健康总览：控制面指标、合规偏差与健康评分（证据不完整显示未知）",
		RunE: ff.query(e, nil, func(cmd *cobra.Command, _ []string, fleet *inventory.Fleet) error {

			base, err := bootstrap.ReadBaseline(cmd.Context(), basePath)
			if err != nil {
				return err
			}
			rep, findings, err := assure.Status(cmd.Context(), assure.CheckRequest{Fleet: fleet, Baseline: base, Region: region})
			if err != nil {
				return err
			}
			if asJSON {
				if err := ncli.WriteCommandResult(cmd, rep, fleet.Freshness); err != nil {
					return err
				}
			} else {
				printStatus(e, rep, topIssues(findings), verbose)
			}
			// A region entirely absent from the capture has no rule
			// assessments. Its expected members must still count as missing.
			if (asJSON || threshold.Valid()) && rep.Incomplete() {
				return exit(ExitIncomplete, "")
			}
			if threshold.Valid() {
				return checkExit(findings, threshold)
			}
			return nil
		}),
	}
	ff.bindRead(c, false)
	c.Flags().TextVar(&threshold, "fail-on", assess.SeverityUnset, "发现达到此级别时返回 3，证据不完整时返回 1")
	c.Flags().StringVar(&basePath, "baseline", "", "基线文件")
	c.Flags().StringVar(&region, "region", "", "只看一个区域")
	c.Flags().BoolVarP(&verbose, "verbose", "v", false, "列出每台交换机")
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	return c
}

func ratio(r status.Ratio) string {
	var value string
	switch {
	case !r.Known && r.Down > 0:
		value = fmt.Sprintf("? (Down %d)", r.Down)
	case !r.Known:
		value = "?"
	case r.Total == 0:
		value = "-"
	case r.Missing+r.Down > 0:
		value = fmt.Sprintf("%d/%d (缺 %d, Down %d)", r.Up, r.Total, r.Missing, r.Down)
	default:
		value = fmt.Sprintf("%d/%d", r.Up, r.Total)
	}
	if r.OutsideConfigDown > 0 {
		value += fmt.Sprintf(" (配置外 Down %d)", r.OutsideConfigDown)
	}
	if r.UnclassifiedDown > 0 {
		value += fmt.Sprintf(" (配置未知 Down %d)", r.UnclassifiedDown)
	}
	return value
}

// topIssues returns, per switch name, its most severe finding.
func topIssues(rep check.Report) map[string]string {
	best := map[string]assess.Finding{}
	for _, f := range rep.Findings() {
		for _, p := range f.Subject.Parts() {
			if p.Kind != "switch" {
				continue
			}
			if cur, ok := best[p.Key]; !ok || f.Severity > cur.Severity {
				best[p.Key] = f
			}
		}
	}
	out := map[string]string{}
	for name, f := range best {
		out[name] = "[" + report.SeverityName(f.Severity) + "] " + f.Title
	}
	return out
}

func printStatus(e env, rep status.Report, issues map[string]string, verbose bool) {
	w := e.stdout
	if m := rep.VPCMembers; m.Degraded+m.Unhealthy > 0 {
		_ = term.Printf(w, "vPC 本地成员冗余降级 %d（经对端转发，一致性成功 %d、不适用 %d），其他成员异常 %d\n",
			m.Degraded, m.Degraded-m.DegradedNA, m.DegradedNA, m.Unhealthy)
	}
	worst, worstScore := "", 101
	unknown := ""
	for _, r := range rep.Regions {
		_ = term.Printf(w, "区域 %s：%s（已知评分最低 %d，平均 %d）  正常 %d / 降级 %d / 故障 %d / 未知 %d\n", r.Name, r.Level, r.Worst, r.Mean,
			r.Levels["正常"], r.Levels["降级"], r.Levels["故障"], r.Levels["未知"])
		if len(r.Switches) == 0 {
			continue
		}
		t := term.NewTable("交换机", "角色", "评分", "等级", "NVE对端", "EVPN", "OSPF", "VNI", "vPC", "聚合", "发现(严/高/中/低)", "主要问题")
		for _, s := range r.Switches {
			t.Add(s.Name, s.Role.String(), fmt.Sprint(s.Score), s.Level.String(),
				ratio(s.NVEPeers), ratio(s.Sessions), ratio(s.OSPF), ratio(s.VNIs), ratio(s.VPC), ratio(s.Bundles),
				fmt.Sprintf("%d/%d/%d/%d", s.Findings["critical"], s.Findings["high"], s.Findings["medium"], s.Findings["low"]), issues[s.Name])
		}
		limit := 5
		if verbose {
			limit = 0
		}
		var b strings.Builder
		omitted, _ := t.Render(&b, limit)
		for line := range strings.SplitSeq(strings.TrimRight(b.String(), "\n"), "\n") {
			_, _ = io.WriteString(w, "  "+line+"\n")
		}
		if omitted > 0 {
			_ = term.Printf(w, "  … 另有 %d 台，使用 -v 查看全部（按评分从低到高）\n", omitted)
		}
		for _, s := range r.Switches {
			if s.Level == status.LevelUnknown {
				if unknown == "" {
					unknown = s.Name
				}
			} else if s.Score < worstScore {
				worst, worstScore = s.Name, s.Score
			}
		}
	}
	if worst != "" {
		_ = term.Printf(w, "\n下一步：fabric switch show %s（最低分）· fabric topology · fabric check --severity high\n", worst)
	} else if unknown != "" {
		_ = term.Printf(w, "\n下一步：fabric switch show %s（核对缺失观测）\n", unknown)
	}
}

func newLocate(e env) *cobra.Command {
	var scope endpoint.Scope
	var vlan, vni string
	var ff fleetReadFlags
	var asJSON bool
	c := &cobra.Command{
		Use:   "locate MAC|IP",
		Short: "终端定位：MAC 或 IP 接在哪台交换机哪个端口，被哪些 VTEP 学到",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.ExactArgs(1)(cmd, args); err != nil {
				return err
			}
			var err error
			scope, err = app.LocationScope(args[0], scope.Region, scope.VRF, vlan, vni)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			return nil
		},
		RunE: ff.query(e, app.LocateDimensions(), func(cmd *cobra.Command, args []string, fleet *inventory.Fleet) error {
			res := assure.Endpoints(fleet).LookupScoped(args[0], scope)
			if asJSON {
				if err := ncli.WriteCommandResult(cmd, res, fleet.Freshness); err != nil {
					return err
				}
			} else {
				printLocate(e, res)
			}
			if res.Status == "ambiguous" {
				return term.WithIssue(exit(ExitIncomplete, "定位结果有歧义，请指定 --region、--vrf、--vlan 或 --vni"), term.Issue{Code: "scope_ambiguous"})
			}
			if res.Status == "incomplete" {
				return term.WithIssue(exit(ExitIncomplete, "定位证据不完整"), term.Issue{Code: "evidence_incomplete"})
			}
			if res.Status == "conflict" {
				return exit(ExitFindings, "观测存在冲突")
			}
			if len(res.Attached)+len(res.Remote) == 0 {
				if len(res.Missing) > 0 {
					return exit(ExitIncomplete, "")
				}
				return exit(ExitFindings, "")
			}
			return nil
		}),
	}
	ff.bindRead(c, false)
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	ncli.SetResultSchema(c, "fabric.locate.v2")
	c.Flags().StringVar(&scope.Region, "region", "", "限制区域")
	c.Flags().StringVar(&scope.VRF, "vrf", "", "限制 VRF")
	c.Flags().StringVar(&vlan, "vlan", "", "限制 VLAN")
	c.Flags().StringVar(&vni, "vni", "", "限制 VNI")
	return c
}

func printLocate(e env, res endpoint.Result) {
	w := e.stdout
	if len(res.Missing) > 0 {
		_, _ = fmt.Fprintf(w, "终端观测不完整：%s\n", strings.Join(res.Missing, "、"))
	}
	if len(res.Attached)+len(res.Remote) == 0 {
		_, _ = fmt.Fprintf(w, "未找到 %s\n", res.Query)
		return
	}
	_, _ = fmt.Fprintf(w, "%s：\n", res.Query)
	for _, l := range res.Attached {
		_, _ = fmt.Fprintf(w, "  接入  %s %s 端口 %s  VLAN %s / VNI %s  MAC %s %s（%s seq %d）\n", l.Region, l.Switch, orDashCLI(l.Port), l.VLAN, l.VNI, l.MAC, l.IP, l.Producer, l.Sequence)
	}
	remote := map[string]map[string]bool{}
	for _, l := range res.Remote {
		if l.PeerLearned {
			_, _ = fmt.Fprintf(w, "  对端学习  %s %s 经 vPC peer-link 学到 VLAN %s 的 MAC %s\n", l.Region, l.Switch, l.VLAN, l.MAC)
			continue
		}
		if remote[l.Region] == nil {
			remote[l.Region] = map[string]bool{}
		}
		remote[l.Region][l.Switch] = true
	}
	for _, region := range slices.Sorted(maps.Keys(remote)) {
		n := len(remote[region])
		_, _ = fmt.Fprintf(w, "  远端  区域 %s 有 %d 台交换机经 EVPN 学到\n", region, n)
	}
	for _, a := range res.Anomalies {
		_, _ = fmt.Fprintf(w, "  ⚠ %s\n", a)
	}
}

func newCapacity(e env) *cobra.Command {
	var ff fleetReadFlags
	var region string
	var lim capacity.Limits
	var top int
	var asJSON bool
	c := &cobra.Command{
		Use:   "capacity",
		Short: "容量：区域资源池与单机规模（VLAN、端口、MAC 表、NVE 对端、聚合）",
		Args: func(cmd *cobra.Command, args []string) error {
			if min(top, lim.VLANs, lim.MACs, lim.NVEPeers, lim.PortChannels) < 1 {
				return fmt.Errorf("%w: 容量上限与 --top 必须为正数", ncli.ErrUsage)
			}
			return cobra.NoArgs(cmd, args)
		},
		RunE: ff.query(e, app.CapacityDimensions(), func(cmd *cobra.Command, _ []string, fleet *inventory.Fleet) error {
			regions := assure.Capacity(fleet, region, lim)
			if asJSON {
				return ncli.WriteCommandResult(cmd, capacity.Top(regions, top), fleet.Freshness)
			}
			printCapacity(e, regions, top)
			return nil
		}),
	}
	ff.bindRead(c, false)
	ncli.SetResultSchema(c, "fabric.capacity.v2")
	d := capacity.DefaultLimits()
	c.Flags().StringVar(&region, "region", "", "只看一个区域")
	c.Flags().IntVar(&lim.VLANs, "max-vlans", d.VLANs, "单机 VLAN 上限")
	c.Flags().IntVar(&lim.MACs, "max-macs", d.MACs, "单机 MAC 表上限")
	c.Flags().IntVar(&lim.NVEPeers, "max-nve-peers", d.NVEPeers, "单机 NVE 对端上限")
	c.Flags().IntVar(&lim.PortChannels, "max-port-channels", d.PortChannels, "单机 port-channel 上限")
	c.Flags().IntVar(&top, "top", 5, "每区域列出利用率最高的交换机数")
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	return c
}

func pct(u capacity.Usage) string {
	switch {
	case u.Used < 0:
		return "?"
	case u.Total <= 0:
		return fmt.Sprintf("%d", u.Used)
	default:
		return fmt.Sprintf("%d/%d %.0f%%", u.Used, u.Total, u.Percent())
	}
}

func printCapacity(e env, regions []capacity.Region, top int) {
	w := e.stdout
	ranked := capacity.Top(regions, top)
	for i, r := range regions {
		var eth, up, reserved, idle, unknown int
		for _, s := range r.Switches {
			eth += s.Ports.Total
			up += s.PortsUp
			reserved += s.PortsReserved
			idle += s.PortsIdle
			unknown += s.PortsUnknown
		}
		_ = term.Printf(w, "区域 %s：以太网端口 %d 个，up %d，已预留 %d，确认空闲 %d，未知 %d\n", r.Name, eth, up, reserved, idle, unknown)
		pools := term.NewTable("资源池", "已用/总量")
		for _, u := range r.Pools {
			pools.Add(u.Name, pct(u))
		}
		renderIndented(w, pools, "  ")
		sw := ranked[i].Switches
		t := term.NewTable("交换机", "VLAN", "以太网端口", "其中 up/预留", "MAC 表", "NVE 对端", "port-channel")
		for _, s := range sw {
			t.Add(s.Name, pct(s.VLANs), pct(s.Ports), fmt.Sprintf("%d/%d", s.PortsUp, s.PortsReserved), pct(s.MACs), pct(s.NVEPeers), pct(s.PortChannels))
		}
		_ = term.Printf(w, "  利用率最高的交换机：\n")
		var b strings.Builder
		_, _ = t.Render(&b, top)
		omitted := ranked[i].SwitchesOmitted
		for line := range strings.SplitSeq(strings.TrimRight(b.String(), "\n"), "\n") {
			_ = term.Printf(w, "  %s\n", line)
		}
		if omitted > 0 {
			_ = term.Printf(w, "  … 另有 %d 台，--top 调整数量\n", omitted)
		}
	}
	_ = term.Printf(w, "\n预留口是 down 但带描述、地址或聚合配置的端口：端口紧张时优先核对并回收（fabric port free --switch <名称>）。\n")
}
