package cli

import (
	"cmp"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/fabric/internal/endpoint"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/term"
)

// nextCommand preserves the read context but never authorizes another live
// read. Callers specify business filters because the next task may use a
// different scope (e.g. --src-region becomes --fabric on a locate command).
func nextCommand(cmd *cobra.Command, action string, args ...string) string {
	words := strings.Fields(invocationName(cmd))
	words = append(words, strings.Fields(action)...)
	words = append(words, args...)
	for _, name := range []string{"environment", "settings", "no-settings", "snapshot", "collection", "intent", "subnet-bits", "select", "exclude", "offline"} {
		flag := cmd.Flags().Lookup(name)
		if flag != nil && name == "snapshot" {
			if ids := flag.Annotations["gatework.dev/snapshot-id"]; len(ids) == 1 {
				words = append(words, "--snapshot", ids[0])
				continue
			}
		}
		if flag == nil || !flag.Changed {
			continue
		}
		switch value := flag.Value; {
		case value.Type() == "bool":
			if value.String() == "true" {
				words = append(words, "--"+name)
			}
		case name == "select" || name == "exclude":
			values, ok := value.(pflag.SliceValue)
			if !ok {
				return ""
			}
			for _, item := range values.GetSlice() {
				words = append(words, "--"+name, item)
			}
		default:
			words = append(words, "--"+name, value.String())
		}
	}
	return term.ShellCommand(words)
}

func locateCommand(cmd *cobra.Command, target string, s endpoint.Scope) string {
	args := []string{target}
	if s.Region != "" {
		args = append(args, "--fabric", s.Region)
	}
	if s.VRF != "" {
		args = append(args, "--vrf", s.VRF)
	}
	if s.VNI != 0 {
		args = append(args, "--vni", s.VNI.String())
	}
	if s.VLAN != 0 {
		args = append(args, "--vlan", s.VLAN.String())
	}
	return nextCommand(cmd, "locate", append(args, "--detail")...)
}

// A fixed import can still describe a historical location even without
// an identity attestation. A conflicting identity is never usable.
func degradedLocationSource(f cache.Freshness) bool {
	return f.Failure != "" || len(f.Stale) != 0 || inventory.FailedReceipt(f.Receipt)
}

func locateStatus(status string, degraded bool) string {
	if degraded {
		return "incomplete"
	}
	return status
}

func vniLabel(g endpoint.Group) string {
	if g.VNI == 0 {
		return "-"
	}
	return g.VNI.String()
}

func locationLabel(status string) string {
	switch status {
	case "local":
		return "本地学习"
	case "dual_homed":
		return "vPC 双归"
	case "remote_only":
		return "仅远端或对端学习，接入口待核"
	case "conflict":
		return "观测冲突"
	case "ambiguous":
		return "多处命中，请缩小查询范围"
	case "not_found":
		return "所查范围未观测到该终端"
	default:
		return "当前证据不足"
	}
}

func printLocate(w io.Writer, cmd *cobra.Command, res endpoint.GroupedResult, scope endpoint.Scope, fleet *inventory.Fleet, detail bool) {
	_ = term.Printf(w, "%s  %s（%d 个候选转发域）\n", res.Query, locationLabel(res.Status), len(res.Groups))
	for _, g := range res.Groups {
		_ = term.Printf(w, "\nFabric %s  VRF %s  VNI %s  %s\n", g.Region, term.Dash(g.VRF), vniLabel(g), locationLabel(g.Status))
		for _, l := range g.Attached {
			_ = term.Printf(w, "  本地 %s %s", l.Switch, cmp.Or(l.Bundle, l.Port, "接入口待核"))
			if len(l.Members) > 0 {
				_ = term.Printf(w, "（活动成员 %s）", strings.Join(l.Members, "、"))
			}
			locationEvidence(w, l)
		}
		printRemote(w, g.Remote, detail)
		for _, anomaly := range g.Anomalies {
			_ = term.Printf(w, "  ⚠ %s\n", anomaly)
		}
	}
	showBindingCoverage(w, res, fleet, detail)
	for _, g := range res.Groups {
		if !detail || len(res.Groups) > 1 {
			s := endpoint.Scope{Region: g.Region, VRF: g.VRF, VNI: g.VNI, VLAN: scope.VLAN}
			if g.VNI == 0 {
				s.VLAN = g.VLAN
			}
			_ = term.Printf(w, "下一步  %s\n", locateCommand(cmd, res.Query, s))
		}
	}
}

func locationEvidence(w io.Writer, l endpoint.Location) {
	_ = term.Printf(w, "  VLAN %s  MAC %s", l.VLAN, l.MAC)
	if l.IP != "" {
		_ = term.Printf(w, "  IP %s", l.IP)
	}
	_ = term.Printf(w, "  %s %s seq %d", string(l.Source), l.Producer, l.Sequence)
	if l.PortSource != "" {
		_ = term.Printf(w, "  端口来源 %s", string(l.PortSource))
	}
	if l.Flags != "" {
		_ = term.Printf(w, "  flags %s", l.Flags)
	}
	_ = term.Printf(w, "\n")
}

func printRemote(w io.Writer, rows []endpoint.Location, detail bool) {
	// Count learning devices, not routes. MAC and MAC-IP are independent
	// witnesses and may coexist for one switch.
	switches := make(map[string]bool)
	for _, l := range rows {
		if !l.PeerLearned {
			switches[l.Switch] = true
		}
	}
	if len(switches) > 0 {
		_ = term.Printf(w, "  远端学习 %d 台设备\n", len(switches))
	}
	shown := 0
	for _, l := range rows {
		if !detail && shown >= 3 && !l.PeerLearned && !l.Conflict {
			continue
		}
		if l.PeerLearned {
			_ = term.Printf(w, "  对端学习 %s 经 vPC peer-link", l.Switch)
		} else {
			_ = term.Printf(w, "  远端 %s → VTEP %s", l.Switch, term.Dash(l.VTEP))
		}
		if len(l.Owners) > 0 {
			_ = term.Printf(w, "（%s）", strings.Join(l.Owners, "/"))
		}
		locationEvidence(w, l)
		shown++
	}
	if n := len(rows) - shown; n > 0 {
		_ = term.Printf(w, "  另有 %d 条证据，可用 --detail 展开\n", n)
	}
}

func showBindingCoverage(w io.Writer, res endpoint.GroupedResult, f *inventory.Fleet, detail bool) {
	var oldest time.Time
	for _, row := range f.Freshness {
		if !row.Oldest.IsZero() && (oldest.IsZero() || row.Oldest.Before(oldest)) {
			oldest = row.Oldest
		}
	}
	if !oldest.IsZero() {
		_ = term.Printf(w, "\n所用证据最早采样 %s\n", oldest.UTC().Format(time.RFC3339))
	}
	for _, r := range res.Coverage {
		source := ""
		if _, err := netip.ParsePrefix(r.Region); f.Intent == nil && err == nil {
			source = "（管理网段推断）"
		}
		_ = term.Printf(w, "绑定表覆盖  %s%s  %d/%d", r.Region, source, r.Complete, r.Total)
		if n := len(r.Missing); n > 0 {
			limit := n
			if !detail {
				limit = min(n, 5)
			}
			_ = term.Printf(w, "  缺证 %s", strings.Join(r.Missing[:limit], "、"))
			if n > limit {
				_ = term.Printf(w, " 等 %d 台", n)
			}
		}
		_ = term.Printf(w, "\n")
	}
}

// Keep each follow-up on its own line so copying it cannot add another
// command or a description to the last argument.
func printNextCommands(w io.Writer, commands ...string) {
	if len(commands) > 0 {
		_ = term.Printf(w, "下一步：%s\n", strings.Join(commands, "\n        "))
	}
}
