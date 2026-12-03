package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/gatework/netops/operator"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/authz"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	njournal "github.com/gatework/netops/store/journal"
	"github.com/gatework/netops/term"

	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
)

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

func (f *changeOptions) show(cmd *cobra.Command, e env) error {
	if evidence.Digest(f.showID).Valid() {
		b, err := reviewed(cmd.Context(), f.plans, f.showID)
		if err != nil {
			return err
		}
		if operator.ReviewingChange(cmd.Context()) {
			perm, err := permissionForPlan(cmd.Context(), f.plans, f.ledger, b)
			if err != nil {
				return err
			}
			ds, err := e.reviewedDevices(cmd.Context(), b)
			if err != nil {
				return err
			}
			return operator.ReviewChange(cmd.Context(), b.ID, ds, string(perm), reviewBundle(b))
		}
		if f.repairIndex {
			if err := e.indexSavedPlan(cmd, b.ID, f.plans); err != nil {
				return err
			}
		}
		if jsonRequested(cmd) {
			return writeChange(cmd, "show", reviewBundle(b))
		}
		printBundle(e, b)
		return showScripts(e, b)
	}
	a, err := njournal.OpenAttempt(cmd.Context(), f.ledger, f.showID)
	if err != nil {
		return err
	}
	b, err := reviewed(cmd.Context(), f.plans, a.Plan)
	if err != nil {
		return err
	}
	rep, err := workflow.ReadReport(cmd.Context(), f.ledger, a, b)
	if err != nil {
		return err
	}
	if jsonRequested(cmd) {
		return writeChange(cmd, "show", rep)
	}
	review := renderPIR(rep, f.format == "markdown")
	if e.operatorNetwork != "" && f.format == "markdown" {
		return writeChange(cmd, "show", map[string]string{"execution_id": a.ID, "markdown": review})
	}
	_, err = fmt.Fprint(e.stdout, review)
	return err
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

func (f *changeOptions) apply(cmd *cobra.Command, e env) error {
	ctx := cmd.Context()
	b, err := reviewed(ctx, f.plans, f.applyID)
	if err != nil {
		return err
	}
	dial, err := f.changeDialer(ctx, e, b)
	if err != nil {
		return err
	}
	guard, err := newGuard(e, f.authzPath)
	if err != nil {
		return err
	}
	if actor := operator.ManagedActor(ctx); actor != "" {
		guard.actor = actor
	}
	perm, err := permissionForPlan(ctx, f.plans, f.ledger, b)
	if err != nil {
		return err
	}
	a, err := njournal.StartAttempt(ctx, f.ledger, b.ID)
	if err != nil {
		return err
	}
	if err := e.indexChange(ctx, b.ID, a.ID, "started"); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(e.stderr, "执行 ID", a.ID); err != nil {
		return err
	}
	st, err := store.Open(f.ledger)
	if err != nil {
		return err
	}
	rep := workflow.Deploy(ctx, workflow.DeployRequest{Attempt: a.ID, Bundle: b, Dial: dial, Journal: a,
		Checkpointed: func(ctx context.Context, r workflow.CheckpointReceipt) error {
			_, err := st.WriteJSON(ctx, workflow.CheckpointPath(a.ID, r.Mgmt), r)
			return err
		}, Gate: f.gate.options(), Authorize: guard.authorize(perm), AuthorizePeer: guard.authorize(authz.PermView), Leases: guard.leases, Holder: guard.holder(a.ID), LeaseTTL: f.leaseTTL})
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	if _, err := st.WriteJSON(persist, workflow.ReportPath(a.ID), rep); err != nil {
		return exit(term.ExitUndecided, "执行 %s 的汇总未能保存：%v", a.ID, err)
	}
	if err := e.indexChange(persist, b.ID, a.ID, "reported"); err != nil {
		return err
	}
	return reportDeploy(cmd, e, a.ID, rep)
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

func (f *changeOptions) verify(cmd *cobra.Command, e env) error {
	ctx := cmd.Context()
	a, err := njournal.OpenAttempt(ctx, f.ledger, f.verifyID)
	if err != nil {
		return err
	}
	b, err := reviewed(ctx, f.plans, a.Plan)
	if err != nil {
		return err
	}
	rep, err := workflow.ReadReport(ctx, f.ledger, a, b)
	if err != nil {
		return err
	}
	dial, err := f.changeDialer(ctx, e, b)
	if err != nil {
		return err
	}
	result, ok := workflow.Verify(ctx, f.ledger, b, rep, a, dial)
	if jsonRequested(cmd) {
		if err := writeChange(cmd, "verify", map[string]any{"execution_id": a.ID, "plan_id": a.Plan, "switches": result}); err != nil {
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
		if err := writeChange(cmd, "apply", map[string]any{"execution_id": journal, "report": rep}); err != nil {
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
			line += " 生成恢复计划：fabric change --plan --rollback-from " + rep.Attempt + " --switch " + r.Mgmt
		}
		_, _ = fmt.Fprintln(w, line)
	}
	if rep.StoppedAt != 0 {
		_, _ = fmt.Fprintf(w, "第 %d 批出现问题，后续批次已停止。\n", rep.StoppedAt)
	}
}

func (f *changeOptions) planRollback(cmd *cobra.Command, e env) error {
	ctx := cmd.Context()
	source, err := njournal.OpenAttempt(ctx, f.ledger, f.rollbackFrom)
	if err != nil {
		return err
	}
	b, err := reviewed(ctx, f.plans, source.Plan)
	if err != nil {
		return err
	}
	dial, err := f.changeDialer(ctx, e, b)
	if err != nil {
		return err
	}
	now := time.Now()
	record, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	restore, err := workflow.PlanRestore(ctx, f.ledger, source, b, f.rollbackSwitch, dial(f.rollbackSwitch), f.save, record, now)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(f.plans, restore.ID))
	if err != nil {
		return err
	}
	if err := workflow.WriteBundle(ctx, st, restore); err != nil {
		return err
	}
	if err := e.indexChange(ctx, restore.ID, "", ""); err != nil {
		return err
	}
	if jsonRequested(cmd) {
		return writeChange(cmd, "plan.rollback", reviewBundle(restore))
	}
	_, err = fmt.Fprintln(e.stdout, restore.ID, restore.Items[0].Review)
	return err
}
