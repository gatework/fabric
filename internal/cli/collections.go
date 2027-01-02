package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

type collectionPage struct {
	Module      string                     `json:"module"`
	Environment string                     `json:"environment"`
	Region      string                     `json:"region,omitempty"`
	Collections []environment.BatchSummary `json:"collections"`
	Next        string                     `json:"next_before,omitempty"`
}

func collectionHint(cmd *cobra.Command, name, region string) string {
	if cmd == nil {
		return term.ShellCommand([]string{"netops", "evidence", "fabric.collections", "--environment", name, "--limit", "5"})
	}
	args := []string{"evidence", "collections"}
	if name != "" {
		args = append(args, "--environment", name)
	}
	if region != "" {
		args = append(args, "--region", region)
	}
	return invocationName(cmd) + " " + term.ShellCommand(args)
}

func newCollections(e env) *cobra.Command {
	var region, before string
	var limit int
	c := &cobra.Command{Use: "collections", Short: "按完成时间倒序列出授权范围内的采集批次", Args: cobra.NoArgs}
	f := c.Flags()
	f.StringVar(&region, "region", "", "限定区域")
	f.StringVar(&before, "before", "", "从此批次之后继续向前翻页")
	f.IntVar(&limit, "limit", 5, "每页批次数（1 到 100）")
	ncli.SetCommandScope(c, "offline_read", "environment")
	ncli.SetResultSchema(c, "fabric.collections.v1")
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		if limit < 1 || limit > 100 {
			return ncli.WithIssue(fmt.Errorf("%w，--limit 应为 1 到 100", ncli.ErrUsage), "limit", "invalid_value")
		}
		if f.Changed("before") && strings.TrimSpace(before) == "" {
			return ncli.WithIssue(ncli.ErrUsage, "before", "invalid_value")
		}
		name, path, err := riskStore(cmd, e)
		if err != nil {
			return err
		}
		ctx := cmd.Context()
		allow := op.DeviceAuthorization(ctx)
		caller, bound := op.CallerFrom(ctx)

		if bound && caller.Environment != name || (e.linked || caller.Managed || e.operatorNetwork != "") && allow == nil {
			return op.ErrDenied
		}
		ref := environment.CollectionRef{Module: "fabric", Environment: name, ID: before}
		rows, err := environment.ListScopedBatches(environment.WithPrivateEnvironment(ctx, name), path, ref, limit+1, func(d device.Device) bool {
			return (region == "" || d.Site == region) && (allow == nil || allow("fabric", d.Clone()))
		})
		if errors.Is(err, environment.ErrReplayUnavailable) {
			return incompleteResult("collection_unavailable", "当前范围无法读取该批次，请重新查询批次首页")
		}
		if err != nil {
			return err
		}
		page := collectionPage{Module: "fabric", Environment: name, Region: region, Collections: rows}
		if len(rows) > limit {
			page.Collections = rows[:limit]
			page.Next = rows[limit-1].ID
		}
		if jsonRequested(cmd) || e.linked {
			return ncli.WriteCommandResult(cmd, page, nil)
		}
		return page.print(cmd, limit)
	}
	return c
}

func (p collectionPage) print(cmd *cobra.Command, limit int) error {
	var b strings.Builder
	fmt.Fprintf(&b, "环境 %s", term.SingleLine(p.Environment))
	if p.Region != "" {
		fmt.Fprintf(&b, " · 区域 %s", term.SingleLine(p.Region))
	}
	if len(p.Collections) == 0 {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), b.String()+" · 当前范围没有更多批次")
		return err
	}
	b.WriteString(" · 最近完成在前\n")
	for _, r := range p.Collections {
		fmt.Fprintf(&b, "%s  设备 %d  失败 %d  %s\n", term.SingleLine(r.Finished), r.Members, r.Failed, term.SingleLine(r.ID))
	}
	if p.Next != "" {
		fmt.Fprintf(&b, "下一页  %s %s\n", collectionHint(cmd, p.Environment, p.Region), term.ShellCommand([]string{"--before", p.Next, "--limit", fmt.Sprint(limit)}))
	}
	_, err := fmt.Fprint(cmd.OutOrStdout(), b.String())
	return err
}
