package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/netops/v2/term"
)

func (f *assignFlags) validateScope(cmd *cobra.Command) error {
	flags := cmd.Flags()
	if !flags.Changed("network") {
		for _, name := range []string{"dual", "region", "tenant", "vlan", "vpc-domain"} {
			if flags.Changed(name) {
				return exit(ExitError, "--%s 仅用于 --network 按网络推荐", name)
			}
		}
		return nil
	}
	if strings.TrimSpace(f.link.Server) == "" || strings.TrimSpace(f.scope.Network) == "" {
		return exit(ExitError, "按网络推荐需要 --server 和 --network")
	}
	for _, name := range []string{"region", "tenant", "plane", "switch"} {
		value, _ := flags.GetString(name)
		if flags.Changed(name) && strings.TrimSpace(value) == "" {
			return exit(ExitError, "--%s 不能为空", name)
		}
	}
	if flags.Changed("vlan") && (f.scope.VLAN < 1 || f.scope.VLAN > int(fabric.MaxVLAN)) {
		return exit(ExitError, "请选择有效的 --vlan")
	}
	if flags.Changed("vpc-domain") && (!f.scope.Dual || f.scope.VPCDomain <= 0) {
		return exit(ExitError, "--vpc-domain 需同时指定 --dual 和有效域编号")
	}
	if flags.Changed("port-channel") && (!f.scope.Dual || f.link.PortChannel < 1 || f.link.PortChannel > 4096) {
		return exit(ExitError, "按网络推荐时 --port-channel 需同时指定 --dual 及有效聚合编号")
	}
	f.scope.Switch = f.sw
	return nil
}

func autoPorts(sheet provision.AssignmentSheet) bool {
	for _, l := range sheet.Links {
		for _, m := range l.Members {
			if m.Port == "auto" {
				return true
			}
		}
	}
	return false
}

func refuseRecommendation(cmd *cobra.Command, e env, r assignmentReport) error {
	rec := r.Recommendation
	r.Handoff = planHandoffInfo{Action: "blocked", Message: rec.Reason}
	if jsonRequested(cmd) {
		if err := writeJSON(cmd, r); err != nil {
			return err
		}
	} else {
		var s strings.Builder
		fmt.Fprintf(&s, "意图版本 %s，快照 %s\n", r.Revision, orDashCLI(r.Snapshot))
		printRecommendation(&s, rec)
		if _, err := fmt.Fprint(e.stdout, s.String()); err != nil {
			return err
		}
	}
	code := "evidence_incomplete"
	switch rec.State {
	case "network_ambiguous", "targets_ambiguous":
		code = "scope_ambiguous"
	case "network_not_found", "profile_not_found":
		code = "not_found"
	case "profile_conflict":
		code = "input_conflict"
	}
	return term.WithIssue(exit(ExitIncomplete, "未生成可用接线，未保存意图或计划"), term.Issue{Code: code, Reason: rec.State})
}

func printRecommendation(s *strings.Builder, rec *provision.Recommendation) {
	fmt.Fprintln(s, rec.Reason)
	for _, n := range rec.Networks {
		fmt.Fprintf(s, "  %s / %s / %s  VLAN %s\n", term.SingleLine(n.Region), term.SingleLine(orDashCLI(n.Tenant)), term.SingleLine(n.Name), n.VLAN)
	}
	for _, c := range rec.Candidates {
		label := "候选"
		if c.Domain != 0 {
			label = fmt.Sprintf("vPC %d", c.Domain)
		}
		if c.Eligible {
			fmt.Fprintf(s, "  %s  条件满足\n", label)
		} else {
			fmt.Fprintf(s, "  %s  排除，%s\n", label, targetReason(c.Reason))
		}
		for _, p := range c.Targets {
			fmt.Fprintf(s, "    %s", term.SingleLine(p.Switch))
			if p.Plane != "" {
				fmt.Fprintf(s, " [%s]", term.SingleLine(p.Plane))
			}
			if p.Port == "" {
				fmt.Fprintf(s, "  %s", targetReason(p.Reason))
			} else {
				fmt.Fprintf(s, "  空闲 %d 个，首选 %s", p.Idle, p.Port)
			}
			for _, k := range slices.Sorted(maps.Keys(p.Excluded)) {
				fmt.Fprintf(s, "，%s %d 个", targetReason(k), p.Excluded[k])
			}
			if len(p.Missing) > 0 {
				fmt.Fprintf(s, "，需补采 %s", missingPortEvidence(p))
			}
			s.WriteByte('\n')
		}
	}
}

func missingPortEvidence(p provision.PortChoice) string {
	var missing []string
	for _, dim := range p.Missing {
		if dim == "lldp" {
			missing = append(missing, "LLDP 或 CDP")
		} else {
			missing = append(missing, string(dim))
		}
	}
	return strings.Join(missing, "、")
}

func targetReason(code string) string {
	switch code {
	case "target_unavailable":
		return "至少一台设备不符合条件"
	case "vpc_unverified":
		return "未证实 vPC 域、对端、保活、互联与一致性健康"
	case "bundle_unavailable":
		return "无法确认两端均可用的聚合编号"
	case "plane_mismatch":
		return "设备接入平面不匹配或缺失"
	case "outside_placement":
		return "不在网络声明的落点内"
	case "identity_unverified":
		return "缺少可匹配管理地址和设备名称的配置"
	case "network_unverified":
		return "VLAN 不可用或 VNI 绑定未通过校验"
	case "no_idle_port":
		return "没有可确认的空闲物理口"
	case "intent_reserved":
		return "已在意图中占用"
	case "not_idle":
		return "链路、MAC 或邻居无法证实空闲"
	case "configured":
		return "已有配置或预留"
	case "neighbor_missing":
		return "缺少 LLDP 或 CDP 邻居表"
	case "neighbor_conflict":
		return "邻居信息冲突，待核实"
	case "no_independent_link":
		return "聚合成员或缺少独立链路状态"
	case "incomplete_evidence":
		return "运行证据不完整"
	default:
		return "待核实"
	}
}
