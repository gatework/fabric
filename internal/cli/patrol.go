package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/term"
)

// Use the shared command's typed result after authorization, comparisons,
// filtering and pagination. Detailed queries keep its full review links.
func newPatrol(layout bootstrap.Env) *cobra.Command {
	var names map[string]string
	c := patrol.Command("fabric", func(ctx context.Context, q patrol.Query) (patrol.Report, error) {
		return app.ReadPatrolWithNames(ctx, q, names)
	}, layout)
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if !patrolSummary(cmd) {
			return run(cmd, args)
		}
		out := cmd.OutOrStdout()
		flag := cmd.Flags().Lookup("json")
		if err := flag.Value.Set("true"); err != nil {
			return err
		}
		names = make(map[string]string)
		defer func() { names = nil }()
		cmd.SetOut(patrolPrinter{out, cmd, names})
		defer func() { cmd.SetOut(out); _ = flag.Value.Set("false") }()
		return run(cmd, args)
	}
	return c
}

func patrolSummary(cmd *cobra.Command) bool {
	if jsonRequested(cmd) || cmd.Flags().Lookup("json") == nil {
		return false
	}
	ok := true
	cmd.Flags().Visit(func(f *pflag.Flag) {
		switch f.Name {
		case "environment", "fabric", "limit", "cursor", "settings", "no-settings", "format", "json":
		default:
			ok = false
		}
	})
	return ok
}

type patrolPrinter struct {
	io.Writer
	cmd   *cobra.Command
	names map[string]string
}

func (w patrolPrinter) WriteOutcome(doc map[string]any) error {
	page, ok := doc["result"].(patrol.Page)
	if !ok {
		return term.ErrResultEncoding
	}
	var b strings.Builder
	fmt.Fprintf(&b, "巡检 %s  ·  规则异常 %d  待核 %d  差异 %d  已证变化 %d\n", term.SingleLine(page.Environment), page.Failures, page.Unknown, page.Differences, page.Changes)
	if page.NeedsVerification > 0 {
		fmt.Fprintf(&b, "其中 %d 项异常的影响待核实\n", page.NeedsVerification)
	}
	for _, r := range page.Reports {
		if !r.ObservedAt.IsZero() {
			fmt.Fprintf(&b, "观测 %s  检查 %d 项\n", r.ObservedAt.UTC().Format("2006-01-02 15:04Z"), r.Checked)
		}
		if !r.Comparable {
			b.WriteString("缺少可比证据，无法判断新增或恢复。\n")
		}
		if len(r.Gaps) > 0 {
			fmt.Fprintf(&b, "证据缺口 %d 项，使用 --detail 查看原因。\n", len(r.Gaps))
		}
	}
	printPatrolItems(&b, page.Items, w.names)
	if page.NextCursor != "" {
		fmt.Fprintf(&b, "下一页  %s\n", w.follow(page, "--cursor", page.NextCursor))
	}
	fmt.Fprintf(&b, "从首页查看明细  %s\n", w.follow(page, "--detail"))
	_, err := io.WriteString(w.Writer, b.String())
	return err
}

func (w patrolPrinter) follow(p patrol.Page, args ...string) string {
	f := w.cmd.Flags()
	if !f.Changed("environment") && p.Environment != "" {
		args = append(args, "--environment", p.Environment)
	}
	for _, key := range []string{"fabric", "limit"} {
		if f.Changed(key) {
			args = append(args, "--"+key, f.Lookup(key).Value.String())
		}
	}
	return nextCommand(w.cmd, "patrol", args...)
}

func printPatrolItems(b *strings.Builder, items []patrol.Item, names map[string]string) {
	last := ""
	for _, i := range items {
		name, issue := names[i.Subject], i.Summary
		if name == "" {
			name = i.Subject
		}
		label := term.SingleLine(joinLabels(i.Region, name))
		if label != last {
			fmt.Fprintf(b, "  %s\n", label)
			last = label
		}
		change := ""
		if i.Change != "incomparable" && i.Change != "unchanged" {
			change = workflowText(i.Change)
		}
		fmt.Fprintf(b, "    %s\n", term.SingleLine(joinLabels(workflowText(i.Severity), workflowText(i.Status), issue, change)))
	}
}
