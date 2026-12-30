package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func runWorkflowRefresh(cmd *cobra.Command, e env, q app.WorkflowRequest, key string, fields []string, digest string, detail bool) error {
	name, path, err := riskStore(cmd, e)
	if err != nil {
		return err
	}
	caller, err := workflowCaller(e, path, name, key, fields)
	if err != nil {
		return err
	}
	q.Environment = name
	ctx := op.WithCaller(cmd.Context(), caller)
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	var collect app.WorkflowCollector
	if digest != "" {
		collect = collectWorkflow(cmd, e, name)
	}
	p, err := app.RefreshWorkflow(ctx, path, layout, q, digest, collect)
	if errors.Is(err, op.ErrDenied) {
		return fmt.Errorf("请核对原任务权限、设备范围和执行状态，再重新预览补采: %w", err)
	}
	if errors.Is(err, op.ErrArguments) {
		return fmt.Errorf("%w: 请使用原任务引用，或指定任务、原批次和已消歧的对象", ncli.ErrUsage)
	}
	if err != nil {
		return err
	}
	if jsonRequested(cmd) {
		_, request := e.delivery.Output.Correlation()
		err = term.WriteOutcome(e.stdout, p.Document(request, digest != "", false))
	} else if digest == "" {
		args := []string{"--context-ref", p.ContextRef, "--submit", "--digest", p.Digest}
		if len(fields) != 0 {
			args = append(args, "--allow-field", strings.Join(fields, ","))
		}
		if key != "" {
			args = append(args, "--identity-key-file", key)
		}
		if !cmd.Flags().Changed("environment") {
			args = append(args, "--environment", name)
		}
		err = term.Printf(e.stdout, "补采预览  原批次 %s  %s  %d 台设备，尚未采集\n设备引用  %s\n采集维度  %s\n核对范围并取得授权后执行  %s\n",
			p.Source, p.Task, p.TargetCount, strings.Join(p.Targets, "、"), strings.Join(p.Dimensions, "、"), nextCommand(cmd, "workflow-refresh", args...))
	} else if p.Workflow != nil {
		err = renderWorkflow(cmd, e.stdout, *p.Workflow, detail)
	} else {
		err = term.Printf(e.stdout, "补采未核实  原批次 %s  新批次 %s  %s，不能据此判断恢复\n", p.Source, term.Dash(p.Collection), p.Issue)
	}
	if err != nil {
		return err
	}
	if code := term.ExitStatus(p.Status()); code != 0 {
		return exit(code, "")
	}
	return nil
}

func collectWorkflow(cmd *cobra.Command, e env, name string) app.WorkflowCollector {
	return func(ctx context.Context, selectors, dims []string) error {
		args := []string{"collect", "--environment", name, "--max-age", "0s", "--quiet", "--json"}
		for _, flag := range []string{"settings", "no-settings"} {
			if f := cmd.Flags().Lookup(flag); f != nil && f.Changed {
				args = append(args, "--"+flag+"="+f.Value.String())
			}
		}
		for _, sel := range selectors {
			args = append(args, "--select", sel)
		}
		for _, dim := range dims {
			args = append(args, "--dimension", dim)
		}
		child := e
		child.stdout, child.stderr = io.Discard, io.Discard
		if rc := run(ctx, args, child); rc != 0 {
			return fmt.Errorf("任务补采未完成，请核对设备清单及采集授权（退出码 %d）", rc)
		}
		return nil
	}
}
