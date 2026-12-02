package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/authz"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	njournal "github.com/gatework/netops/store/journal"
	"github.com/gatework/netops/term"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
)

func newChange(e env) *cobra.Command {
	var plans, ledger string
	parent := &cobra.Command{Use: "change", Short: "规划、审阅、执行及复核设备变更"}
	changeDirectories(parent, &plans, &ledger)
	plan := newPlan(e, &plans)
	plan.AddCommand(newRollbackPlan(e, &plans, &ledger))
	parent.AddCommand(plan, newChangeShow(e, &plans, &ledger), newChangeApply(e, &plans, &ledger), newChangeVerify(e, &plans, &ledger))
	return parent
}

// changeDirectories selects the same review and execution stores for both apply spellings.
func changeDirectories(parent *cobra.Command, plans, ledger *string) {
	parent.PersistentFlags().StringVar(plans, "plans", "plans", "已审计划根目录")
	parent.PersistentFlags().StringVar(ledger, "journal", "executions", "执行记录根目录")
}

func newDeploy(e env) *cobra.Command {
	var plans, ledger, path string
	parent := &cobra.Command{Use: "deploy", Short: "按已保存的计划目录下发配置"}
	changeDirectories(parent, &plans, &ledger)
	apply := newChangeApply(e, &plans, &ledger)
	apply.Use, apply.Args = "apply", cobra.NoArgs
	apply.Flags().StringVar(&path, "plan", "", "所选环境计划根目录下的已审计划目录")
	_ = apply.MarkFlagRequired("plan")
	run := apply.RunE
	apply.RunE = func(cmd *cobra.Command, _ []string) error {
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		root, err := filepath.Abs(plans)
		if err != nil {
			return err
		}
		if filepath.Dir(abs) != root {
			return fmt.Errorf("%w: --plan 须位于所选环境的计划根目录 %s，显式计划根目录使用 --plans", ncli.ErrUsage, root)
		}
		return run(cmd, []string{filepath.Base(abs)})
	}
	parent.AddCommand(apply)
	return parent
}

func reviewed(ctx context.Context, root, id string) (*workflow.Bundle, error) {
	if !evidence.Digest(id).Valid() {
		return nil, fmt.Errorf("无效计划 ID")
	}
	b, err := workflow.ReadBundle(ctx, filepath.Join(root, id))
	if err == nil && b.ID != id {
		return nil, workflow.ErrTampered
	}
	return b, err
}

func newChangeShow(e env, plans, ledger *string) *cobra.Command {
	var format string
	c := &cobra.Command{Use: "show PLAN_ID|EXECUTION_ID", Short: "读取计划或历史执行记录", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if format != "text" && format != "markdown" && format != "json" {
			return exit(ExitError, "无效格式 %s", format)
		}
		if evidence.Digest(args[0]).Valid() {
			if format == "markdown" {
				return exit(ExitError, "Markdown 复盘需要执行 ID")
			}
			b, err := reviewed(cmd.Context(), *plans, args[0])
			if err != nil {
				return err
			}
			if jsonRequested(cmd) {
				return writeJSON(cmd, reviewBundle(b))
			}
			printBundle(e, b)
			return showScripts(e, b)
		}
		a, err := njournal.OpenAttempt(cmd.Context(), *ledger, args[0])
		if err != nil {
			return err
		}
		b, err := reviewed(cmd.Context(), *plans, a.Plan)
		if err != nil {
			return err
		}
		rep, err := workflow.ReadReport(cmd.Context(), *ledger, a, b)
		if err != nil {
			return err
		}
		if jsonRequested(cmd) {
			return writeJSON(cmd, rep)
		}
		_, err = fmt.Fprint(e.stdout, renderPIR(rep, format == "markdown"))
		return err
	}}
	c.Flags().StringVar(&format, "format", "text", "text、json 或执行复盘 markdown")
	return c
}

func showScripts(e env, b *workflow.Bundle) error {
	for _, it := range b.Items {
		if _, err := fmt.Fprintln(e.stdout, it.Member.Name, it.Mgmt); err != nil {
			return err
		}
		script := it.Plan.Script()
		for _, cmd := range script.Commands {
			if _, err := fmt.Fprintln(e.stdout, cmd.Display()); err != nil {
				return err
			}
		}
		if len(script.Rollback) > 0 {
			if _, err := fmt.Fprintln(e.stdout, "逆向命令"); err != nil {
				return err
			}
			for _, cmd := range script.Rollback {
				if _, err := fmt.Fprintln(e.stdout, cmd.Display()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func newChangeApply(e env, plans, ledger *string) *cobra.Command {
	var confirm, authzPath string
	var leaseTTL time.Duration
	var ssh bootstrap.SSH
	var gf gateFlags
	c := &cobra.Command{Use: "apply PLAN_ID", Short: "确认计划 ID 后按批次写入并复核", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		if err := ncli.ConfirmDigest(evidence.Digest(args[0]), confirm); err != nil {
			if errors.Is(err, evidence.ErrInvalid) {
				return fmt.Errorf("%w: PLAN_ID 和 --confirm 需要完整摘要", ncli.ErrUsage)
			}
			return err
		}
		b, err := reviewed(ctx, *plans, args[0])
		if err != nil {
			return err
		}
		creds, err := e.credentials(ctx)
		if err != nil {
			return err
		}
		dial, err := ssh.Dialer(creds)
		if err != nil {
			return err
		}
		guard, err := newGuard(e, authzPath)
		if err != nil {
			return err
		}
		perm, err := permissionForPlan(ctx, *plans, *ledger, b)
		if err != nil {
			return err
		}
		a, err := njournal.StartAttempt(ctx, *ledger, b.ID)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintln(e.stderr, "执行 ID", a.ID); err != nil {
			return err
		}
		st, err := store.Open(*ledger)
		if err != nil {
			return err
		}
		rep := workflow.Deploy(ctx, workflow.DeployRequest{Attempt: a.ID, Bundle: b, Dial: dial, Journal: a,
			Checkpointed: func(ctx context.Context, r workflow.CheckpointReceipt) error {
				_, err := st.WriteJSON(ctx, workflow.CheckpointPath(a.ID, r.Mgmt), r)
				return err
			}, Gate: gf.options(), Authorize: guard.authorize(perm), Leases: guard.leases, Holder: guard.holder(b.ID), LeaseTTL: leaseTTL})
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		defer cancel()
		if _, err := st.WriteJSON(persist, workflow.ReportPath(a.ID), rep); err != nil {
			return exit(term.ExitUndecided, "执行 %s 的汇总未能保存：%v", a.ID, err)
		}
		return reportDeploy(cmd, e, a.ID, rep)
	}}
	c.Flags().StringVar(&confirm, "confirm", "", "必填，须与所审计划的完整 ID 一致")
	c.Flags().StringVar(&authzPath, "authz", "", "设备权限策略")
	c.Flags().DurationVar(&leaseTTL, "lease-ttl", time.Hour, "设备租约时长")
	sshFlags(c, &ssh)
	gf.bind(c)
	return c
}

// permissionForPlan binds a native rollback to the original ledger before authorizing it.
func permissionForPlan(ctx context.Context, plans, ledger string, b *workflow.Bundle) (authz.Permission, error) {
	if len(b.Items) != 1 {
		return authz.PermDeploy, nil
	}
	it := b.Items[0]
	restore, ok := it.Plan.Change().(nxos.CheckpointRestore)
	if !ok {
		return authz.PermDeploy, nil
	}
	original, err := njournal.OpenAttempt(ctx, ledger, restore.Source)
	if err != nil {
		return authz.PermRollback, err
	}
	source, err := reviewed(ctx, plans, original.Plan)
	if err != nil {
		return authz.PermRollback, err
	}
	return authz.PermRollback, workflow.CheckRestore(ctx, ledger, original, source, it, b.RestoreHealth)
}

func newChangeVerify(e env, plans, ledger *string) *cobra.Command {
	var ssh bootstrap.SSH
	c := &cobra.Command{Use: "verify EXECUTION_ID", Short: "按执行记录只读复核交换机配置与健康", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		a, err := njournal.OpenAttempt(ctx, *ledger, args[0])
		if err != nil {
			return err
		}
		b, err := reviewed(ctx, *plans, a.Plan)
		if err != nil {
			return err
		}
		rep, err := workflow.ReadReport(ctx, *ledger, a, b)
		if err != nil {
			return err
		}
		creds, err := e.credentials(ctx)
		if err != nil {
			return err
		}
		dial, err := ssh.Dialer(creds)
		if err != nil {
			return err
		}
		result, ok := workflow.Verify(ctx, *ledger, b, rep, a, dial)
		if jsonRequested(cmd) {
			if err := writeJSON(cmd, map[string]any{"execution_id": a.ID, "plan_id": a.Plan, "switches": result}); err != nil {
				return err
			}
		} else {
			for _, r := range result {
				if _, err := fmt.Fprintln(e.stdout, r.Switch, r.Status, r.Detail); err != nil {
					return err
				}
			}
		}
		if !ok {
			return exit(term.ExitUndecided, "执行结果尚未全部核实")
		}
		return nil
	}}
	sshFlags(c, &ssh)
	return c
}

func outcomeText(o workflow.Outcome) string {
	switch o {
	case workflow.OutcomeVerified:
		return "已验证"
	case workflow.OutcomeSaveFailed:
		return "运行配置已验证，保存未确认"
	case workflow.OutcomeSkipped:
		return "已跳过"
	case workflow.OutcomeDrifted:
		return "配置已变化，拒绝执行"
	case workflow.OutcomeFailed:
		return "失败"
	case workflow.OutcomeUncertain:
		return "结果不确定（禁止自动重试）"
	case workflow.OutcomeDegraded:
		return "已写入但健康退化"
	default:
		return string(o)
	}
}

func reportDeploy(cmd *cobra.Command, e env, journal string, rep workflow.DeployReport) error {
	if jsonRequested(cmd) {
		if err := writeJSON(cmd, map[string]any{"execution_id": journal, "report": rep}); err != nil {
			return err
		}
	} else {
		printDeploy(e, rep)
		_, _ = fmt.Fprintf(e.stdout, "执行记录：%s\n", journal)
	}
	if !rep.OK() {
		for _, r := range rep.Results {
			if r.Outcome == workflow.OutcomeUncertain || r.Outcome == workflow.OutcomeDegraded || r.Outcome == workflow.OutcomeSaveFailed {
				return exit(term.ExitUndecided, "变更需要复核")
			}
		}
		return exit(ExitIncomplete, "下发未全部完成，请检查执行记录")
	}
	return nil
}

func printDeploy(e env, rep workflow.DeployReport) {
	w := e.stdout
	if !rep.Decision.Allowed {
		_, _ = fmt.Fprintln(w, "\n变更闸门拒绝执行，未连接任何设备：")
		for _, r := range rep.Decision.Refusals {
			_, _ = fmt.Fprintf(w, "  - %s\n", r)
		}
		return
	}
	for _, b := range rep.Decision.Bypassed {
		_, _ = fmt.Fprintf(w, "\n⚠ 紧急变更，已绕过：%s（原因：%s）\n", b, rep.Decision.Reason)
	}
	_, _ = fmt.Fprintln(w, "\n下发结果：")
	for _, r := range rep.Results {
		line := fmt.Sprintf("  第 %d 批 %s：%s", r.Wave, r.Switch, outcomeText(r.Outcome))
		if r.Detail != "" {
			line += "（" + r.Detail + "）"
		}
		if len(r.Lost) > 0 {
			line += " 丢失：" + strings.Join(r.Lost, "、")
		}
		if r.Checkpoint != "" && r.Outcome != workflow.OutcomeVerified {
			line += " 回滚：fabric change plan rollback " + rep.Attempt + " --switch " + r.Mgmt
		}
		_, _ = fmt.Fprintln(w, line)
	}
	if rep.StoppedAt != 0 {
		_, _ = fmt.Fprintf(w, "第 %d 批出现问题，后续批次已停止。\n", rep.StoppedAt)
	}
}

func newRollbackPlan(e env, plans, ledger *string) *cobra.Command {
	var mgmt string
	var ssh bootstrap.SSH
	var rec recordFlags
	var save bool
	c := &cobra.Command{Use: "rollback EXECUTION_ID", Short: "审阅并保存一次原生 checkpoint 恢复计划", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		addr, err := netip.ParseAddr(mgmt)
		if err != nil {
			return err
		}
		source, err := njournal.OpenAttempt(ctx, *ledger, args[0])
		if err != nil {
			return err
		}
		b, err := reviewed(ctx, *plans, source.Plan)
		if err != nil {
			return err
		}
		creds, err := e.credentials(ctx)
		if err != nil {
			return err
		}
		dial, err := ssh.Dialer(creds)
		if err != nil {
			return err
		}
		now := time.Now()
		record, err := rec.record(e, now)
		if err != nil {
			return err
		}
		restore, err := workflow.PlanRestore(ctx, *ledger, source, b, addr, dial(addr), save, record, now)
		if err != nil {
			return err
		}
		st, err := store.Open(filepath.Join(*plans, restore.ID))
		if err != nil {
			return err
		}
		if err := workflow.WriteBundle(ctx, st, restore); err != nil {
			return err
		}
		if jsonRequested(cmd) {
			return writeJSON(cmd, reviewBundle(restore))
		}
		_, err = fmt.Fprintln(e.stdout, restore.ID, restore.Items[0].Review)
		return err
	}}
	c.Flags().StringVar(&mgmt, "switch", "", "原执行中的交换机管理地址")
	_ = c.MarkFlagRequired("switch")
	c.Flags().BoolVar(&save, "save", false, "复核后保存恢复的配置")
	rec.bind(c)
	sshFlags(c, &ssh)
	return c
}
