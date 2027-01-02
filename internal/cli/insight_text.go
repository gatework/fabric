package cli

import (
	"cmp"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/term"
)

// Text and machine output consume the same projected page. Never join back
// to private device data to replace a withheld name or address.
func printInsight(c *cobra.Command, p app.Insight) {
	w := c.OutOrStdout()
	line := func(format string, args ...any) {
		_ = term.Printf(w, "%s\n", term.SingleLine(strings.TrimSpace(fmt.Sprintf(format, args...))))
	}
	line("%s  ·  覆盖 %s  ·  缺口 %d", c.Short, workflowText(p.Coverage), p.GapCount)
	if p.Collection != "" {
		line("采集  %s", p.Collection)
	}
	if p.Evaluation != "" {
		line("评估  %s", p.Evaluation)
	}
	printInsightSummary(line, p)
	if p.Review != nil {
		renderWorkflowEvidence(c, line, app.WorkflowResult{Review: p.Review}, app.WorkflowRequest{})
	}
	if p.Differences > 0 {
		line("差异  %d 项", p.Differences)
	}
	printFindings(line, p.Findings)
	printInsightRows(line, p.Rows)
	for _, o := range p.Objects {
		line("%s", joinLabels(o.Kind, subjectLabel(o), objectScope(o)))
	}
	for _, f := range p.Facts {
		line("%s  %s = %v  %s", subjectLabel(f.Subject), f.Attribute, f.Value, f.Source)
	}
	for _, r := range p.Relations {
		line("%s  ── %s →  %s", subjectLabel(r.From), r.Predicate, subjectLabel(r.To))
	}
	for _, r := range p.Receipts {
		at := "时间未知"
		if !r.ObservedAt.IsZero() {
			at = r.ObservedAt.UTC().Format(time.RFC3339)
		}
		if r.Stale {
			at += "（已过期）"
		}
		line("%s  %s  VRF %s  %s  %s", r.Region, r.Device, r.VRF, workflowText(r.Status), at)
	}
	if len(p.References) > 0 {
		printReferences(w, p.References)
	}

	detail, _ := c.Flags().GetBool("detail")
	if detail || c.Name() == "explain" {
		for _, v := range p.Evidence {
			line("%s  %s  %s  %s  %s  %s  %s", v.Device, v.Dimension, v.ObservedAt, workflowText(v.Quality), workflowText(v.Identity), workflowText(v.Freshness), v.ID)
		}
	} else if len(p.Evidence) > 0 {
		line("本页证据 %d 条，使用 --detail 查看引用", len(p.Evidence))
	}
	for _, g := range groupGaps(p.Gaps, detail) {
		line("缺证  %s", joinLabels(g.Subject, g.Dimension, workflowText(g.Code), workflowText(g.Reason)))
	}
	for _, a := range p.Actions {
		line("下一步  %s  %s", a.Operation, workflowText(a.Reason))
	}
	if p.NextCursor != "" {
		line("下一页  %s", insightNextPage(c, p.NextCursor))
	}
}

func joinLabels(values ...string) string {
	var parts []string
	for _, v := range values {
		if v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "  ")
}

func subjectLabel(o app.ObjectRef) string { return joinLabels(o.Name, o.ID) }

func scopeLabel(s app.Scope) string {
	parts := []string{s.Region, s.Device}
	if s.VRF != "" {
		parts = append(parts, "VRF "+s.VRF)
	}
	if s.VLAN != 0 {
		parts = append(parts, fmt.Sprintf("VLAN %d", s.VLAN))
	}
	if s.VNI != 0 {
		parts = append(parts, fmt.Sprintf("VNI %d", s.VNI))
	}
	return joinLabels(parts...)
}

func printReferences(w io.Writer, refs []app.ReferenceInfo) {
	if len(refs) == 0 {
		_ = term.Printf(w, "暂无登记版本\n")
		return
	}
	for _, r := range refs {
		state := "未启用"
		if r.Active {
			state = "已启用"
		}
		_ = term.Printf(w, "%s  %s  %s  %s\n  摘要  %s\n", term.SingleLine(r.Kind), term.SingleLine(r.Version), state, term.SingleLine(r.RegisteredAt), term.SingleLine(r.Digest))
	}
}

func printInsightRows(line func(string, ...any), rows []app.TaskRow) {
	for _, r := range rows {
		status := workflowText(r.Status)
		if r.Stale {
			status += "（已过期）"
		}
		item := workflowText(r.Item)
		if strings.EqualFold(r.Protocol, item) {
			item = ""
		}
		parts := []string{cmp.Or(r.Switch, r.Scope.Device), r.Scope.Region, r.Scope.VRF, r.Prefix, r.Interface, strings.ToUpper(r.Protocol), r.Peer, r.Address, r.IP, r.MAC, item, status}
		if h := r.NextHop; h != nil {
			parts = append(parts, "→", h.Action, h.Address, h.Interface, h.VRF, h.Protocol)
		}
		if r.Expected != "" || r.Actual != "" {
			parts = append(parts, "预期 "+term.Dash(r.Expected), "实测 "+term.Dash(r.Actual))
		}
		parts = append(parts, workflowText(r.Reason))
		line("%s", joinLabels(parts...))
	}
}

func insightSample[T any](line func(string, ...any), label string, items []T) []T {
	const limit = 5
	if len(items) <= limit {
		return items
	}
	line("%s  共 %d 条，显示前 %d 条，使用 --json 查看本页全部记录", label, len(items), limit)
	return items[:limit]
}

func printInsightSummary(line func(string, ...any), p app.Insight) {
	if q := p.Quality; q != nil {
		line("设备 %d  中断 %d  恢复 %d  采集跨度 %d ms", q.Total, q.Interrupted, q.Recovered, q.RuntimeSpanMS)
		for _, m := range insightSample(line, "设备明细", q.Members) {
			line("%s  %s  %s", m.Subject, workflowText(m.State), workflowText(m.Failure))
		}
	}
	if d := p.Diagnosis; d != nil {
		line("%s  本页确认 %d  待核 %d", d.Scenario, d.Confirmed, d.Unconfirmed)
		if len(d.EvidenceNeeded) > 0 {
			line("待补证据  %s", strings.Join(d.EvidenceNeeded, "、"))
		}
	}
	if r := p.Explanation; r != nil {
		line("%s  %s  %s", r.ID, r.Title, workflowText(r.Severity))
		line("所需证据  %s  %s", strings.Join(r.Dimensions, "、"), r.Requirement)
	}
	if v := p.Preview; v != nil {
		line("预览  %s  %s  %s", v.Change, workflowText(v.Disposition), workflowText(v.Reason))
		if v.VLAN != 0 {
			line("VLAN  %d", v.VLAN)
		}
	}
}

func objectScope(o app.ObjectRef) string {
	s := o.Scope
	if s.Device == o.ID || strings.HasPrefix(o.ID, s.Device+".") {
		s.Device = ""
	}
	if o.Name == s.VRF {
		s.VRF = ""
	}
	return scopeLabel(s)
}

func findingLabel(f app.Finding) string {
	o := f.Subject
	label := joinLabels(o.Name, scopeLabel(o.Scope))
	if label == "" || label == o.Scope.Region {
		label = joinLabels(label, o.Kind)
	}
	return joinLabels(workflowText(f.Severity), app.RuleTitle(f.Rule), workflowText(f.Verdict), label, workflowText(f.Transition), workflowText(f.Reason))
}

// Keep page order so a displayed problem can be located in the JSON result.
func printFindings(line func(string, ...any), findings []app.Finding) {
	last := ""
	for _, f := range findings {
		s := &f.Subject.Scope
		label := joinLabels(s.Region, cmp.Or(f.DisplayDevice, s.Device))
		if s.Device == "" {
			line("  %s", findingLabel(f))
			last = ""
			continue
		}
		if label != last {
			line("  %s", label)
			last = label
		}
		if f.Subject.Name == f.DisplayDevice {
			f.Subject.Name = ""
		}
		s.Region, s.Device = "", ""
		line("    %s", findingLabel(f))
	}
}

// Replay only query flags and the shared source selection. Never copy
// unrelated inherited flags into a suggested shell command.
func insightNextPage(c *cobra.Command, cursor string) string {
	args := []string{"--cursor", cursor}
	c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Changed {
			return
		}
		switch f.Name {
		case "cursor", "json", "format", "help", "fabric":
			return
		}
		if list, ok := f.Value.(pflag.SliceValue); ok {
			for _, v := range list.GetSlice() {
				args = append(args, "--"+f.Name, v)
			}
		} else if f.Value.Type() == "bool" {
			args = append(args, "--"+f.Name+"="+f.Value.String())
		} else {
			args = append(args, "--"+f.Name, f.Value.String())
		}
	})
	return nextCommand(c, c.Parent().Name()+" "+c.Name(), args...)
}
