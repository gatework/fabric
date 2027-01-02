package cli

import (
	"fmt"
	"io"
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
				printStatus(cmd, e, rep, topIssues(findings), verbose)
				peerAssumptions(cmd, e, fleet)
			}
			// A region entirely absent from the capture has no rule
			// assessments. Its expected members must still count as missing.
			if rep.Incomplete() {
				return incompleteResult("evidence_incomplete", "健康评估缺少完整证据")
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
	c.Flags().BoolVarP(&verbose, "verbose", "v", false, "列出全部交换机及控制面、聚合和分级发现")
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

func printStatus(cmd *cobra.Command, e env, rep status.Report, issues map[string]string, verbose bool) {
	w := e.stdout
	if m := rep.VPCMembers; m.Degraded+m.Unhealthy > 0 {
		_ = term.Printf(w, "vPC 本地成员冗余降级 %d（经对端转发，一致性成功 %d、不适用 %d），其他成员异常 %d\n",
			m.Degraded, m.Degraded-m.DegradedNA, m.DegradedNA, m.Unhealthy)
	}
	worst, worstScore, area := "", 101, ""
	unknown := ""
	for _, r := range rep.Regions {
		score := "评分待核"
		if len(r.Switches) > r.Levels["未知"] {
			score = fmt.Sprintf("已知评分最低 %d，平均 %d", r.Worst, r.Mean)
		}
		_ = term.Printf(w, "区域 %s：%s（%s）  正常 %d / 降级 %d / 故障 %d / 未知 %d\n", r.Name, r.Level, score,
			r.Levels["正常"], r.Levels["降级"], r.Levels["故障"], r.Levels["未知"])
		if len(r.Switches) == 0 {
			continue
		}
		printStatusTable(w, r, issues, verbose)
		for _, s := range r.Switches {
			if s.Level == status.LevelUnknown {
				if unknown == "" {
					unknown = s.Name
				}
			} else if s.Score < worstScore {
				worst, worstScore, area = s.Name, s.Score, r.Name
			}
		}
	}
	if rep.Incomplete() {
		_ = term.Printf(w, "证据不完整，未知设备不计入评分。使用 --json 查看逐台缺项。\n")
	}
	if worst != "" {
		_ = term.Printf(w, "\n下一步：%s\n", nextCommand(cmd, "switch show", worst))
		_ = term.Printf(w, "  %s\n", nextCommand(cmd, "peers", "--fabric", area, "--switch", worst, "--issues"))
	} else if unknown != "" {
		_ = term.Printf(w, "\n下一步：%s\n", nextCommand(cmd, "switch show", unknown))
	}
}

func newLocate(e env) *cobra.Command {
	var scope endpoint.Scope
	var vlan, vni string
	var ff fleetReadFlags
	var asJSON, detail bool
	c := &cobra.Command{
		Use:     "locate MAC|IP",
		Short:   "终端定位：MAC 或 IP 接在哪台交换机哪个端口，被哪些 VTEP 学到",
		Long:    "在当前环境按 Fabric 和转发域定位 IP 或 MAC。对照 MAC-IP、L2RIB 和本地 MAC 表，区分接入、对端学习和远端 VTEP。\n--detail 展开所有证据行。与 --json 合用时输出分组结构 fabric.locate.detail.v1。",
		Example: "  fabric locate 192.0.2.10\n  fabric locate 0050.56ab.cdef --fabric dc1 --vrf PROD --detail",
		Args: func(cmd *cobra.Command, args []string) error {
			if detail {
				ncli.SetResultSchema(cmd, "fabric.locate.detail.v1")
			}
			if err := exactOperands(1)(cmd, args); err != nil {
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
			index := assure.Endpoints(fleet)
			var status string
			degraded := fleet.ReadFailed || fleet.RuntimeSkewed() || slices.ContainsFunc(fleet.Freshness, degradedLocationSource)
			if asJSON && !detail {
				res := index.LookupScoped(args[0], scope)
				status = locateStatus(res.Status, degraded)
				res.Status = status
				if err := ncli.WriteCommandResult(cmd, res, fleet.Freshness); err != nil {
					return err
				}
			} else {
				res, err := groupedLocation(e, index, args[0], &scope, asJSON)
				if err != nil {
					return err
				}
				status = locateStatus(res.Status, degraded)
				res.Status = status
				if asJSON {
					if err := ncli.WriteCommandResult(cmd, res, fleet.Freshness); err != nil {
						return err
					}
				} else {
					printLocate(e.stdout, cmd, res, scope, fleet, detail)
				}
			}
			switch status {
			case "ambiguous":
				return term.WithIssue(exit(ExitIncomplete, "定位结果有歧义，请指定 --fabric、--vrf、--vlan 或 --vni"), term.Issue{Code: "scope_ambiguous"})
			case "incomplete":
				return term.WithIssue(exit(ExitIncomplete, "定位证据不完整"), term.Issue{Code: "evidence_incomplete"})
			case "conflict":
				return exit(ExitFindings, "观测存在冲突")
			case "not_found":
				return exit(ExitFindings, "")
			}
			return nil
		}),
	}
	ff.bindRead(c, false)
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	c.Flags().BoolVar(&detail, "detail", false, "展开各转发域的全部观测、VTEP 归属与缺证设备")
	ncli.SetResultSchema(c, "fabric.locate.v2")
	c.Flags().StringVar(&scope.Region, "region", "", "限制区域")
	c.Flags().StringVar(&scope.VRF, "vrf", "", "限制 VRF")
	c.Flags().StringVar(&vlan, "vlan", "", "限制 VLAN")
	c.Flags().StringVar(&vni, "vni", "", "限制 VNI")
	return c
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
				if err := ncli.WriteCommandResult(cmd, capacity.Top(regions, top), fleet.Freshness); err != nil {
					return err
				}
			} else {
				printCapacity(e, regions, top)
			}
			if slices.ContainsFunc(regions, func(r capacity.Region) bool { return r.SwitchesIncomplete > 0 }) {
				return incompleteResult("capacity_incomplete", "部分设备容量待核，请检查配置和运行证据")
			}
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
		if len(r.Pools) > 0 {
			renderIndented(w, pools, "  ")
		}
		sw := ranked[i].Switches
		t := term.NewTable("交换机", "VLAN", "以太网端口", "其中 up/预留", "MAC 表", "NVE 对端", "port-channel")
		for _, s := range sw {
			t.Add(s.Name, pct(s.VLANs), pct(s.Ports), fmt.Sprintf("%d/%d", s.PortsUp, s.PortsReserved), pct(s.MACs), pct(s.NVEPeers), pct(s.PortChannels))
		}
		if len(sw) == 0 {
			_ = term.Printf(w, "  当前区域无可用设备记录。\n")
			continue
		}
		_ = term.Printf(w, "  资源用量（按利用率排序）\n")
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

func groupedLocation(e env, index *endpoint.Index, target string, scope *endpoint.Scope, asJSON bool) (endpoint.GroupedResult, error) {
	res := index.LookupGrouped(target, *scope)
	if asJSON || res.Status != "ambiguous" {
		return res, nil
	}
	selected, ok, err := selectDomain(e, res, *scope)
	if err != nil || !ok {
		return res, err
	}
	*scope = selected
	return index.LookupGrouped(target, selected), nil
}

func printStatusTable(w io.Writer, r status.Region, issues map[string]string, verbose bool) {
	t := term.NewTable("交换机", "角色", "评分", "等级", "主要问题")
	if verbose {
		t = term.NewTable("交换机", "角色", "评分", "等级", "NVE对端", "EVPN", "OSPF", "VNI", "vPC", "聚合", "发现(严/高/中/低)", "主要问题")
	}
	for _, s := range r.Switches {
		value := fmt.Sprint(s.Score)
		if s.Level == status.LevelUnknown {
			value = "?"
		}
		if !verbose {
			t.Add(s.Name, s.Role.String(), value, s.Level.String(), term.Dash(issues[s.Name]))
			continue
		}
		t.Add(s.Name, s.Role.String(), value, s.Level.String(),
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
}
