package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/authz"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	njournal "github.com/gatework/netops/v2/store/journal"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
)

func reviewed(ctx context.Context, root, id string) (*review.Bundle, error) {
	if !evidence.Digest(id).Valid() {
		return nil, fmt.Errorf("无效计划 ID")
	}
	b, err := review.ReadBundle(ctx, filepath.Join(root, id))
	if err == nil && b.ID != id {
		return nil, review.ErrTampered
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
			if err := e.indexSavedPlan(cmd, b.ID); err != nil {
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
	defer a.Close()
	b, err := reviewed(cmd.Context(), f.plans, a.Plan)
	if err != nil {
		return err
	}
	rep, err := deploy.ReadReport(cmd.Context(), f.ledger, a, b)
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

func showScripts(e env, b *review.Bundle) error {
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
	if e.linked || e.operatorNetwork != "" || operator.ManagedActor(ctx) != "" {
		return exit(ExitError, "设备写入仅允许在本地 CLI 审阅并确认后执行")
	}
	b, err := reviewed(ctx, f.plans, f.applyID)
	if err != nil {
		return err
	}
	if b.ExecutionOwner != "cli" {
		return errExecutionOwner
	}
	perm, err := permissionForPlan(ctx, f.plans, f.ledger, b)
	if err != nil {
		return err
	}
	dial, devices, err := f.changeDialer(ctx, e, b)
	if err != nil {
		return err
	}
	guard, err := newGuard(ctx, e, f.authzPath)
	if err != nil {
		return err
	}
	guard.bind(ctx, devices)
	logger := ncli.OperationLogger(ctx).With("module", "fabric", "operation", "fabric.change.apply")
	a, err := njournal.StartAttempt(ctx, f.ledger, b.ID)
	if err != nil {
		return err
	}
	defer a.Close()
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
	layout := nboot.Env{App: bootstrap.App, Home: e.home, Environ: e.environ}
	if err := app.RecordChange(ctx, layout, b.Environment, a.ID, devices, time.Time{}, nil); err != nil {
		return err
	}
	// A panic during deployment cannot prove that no bytes were sent.
	// Preserve the durable attempt for manual reconciliation at the boundary.
	executing := true
	defer func() {
		if executing {
			e.delivery.Sent(a.ID)
		}
	}()
	rep := deploy.Deploy(ctx, deploy.Request{Logger: logger, Attempt: a.ID, Bundle: b, Dial: dial, Journal: a,
		ApproveRestore: func(digest evidence.Digest, d ndevice.Device) error {
			if string(digest) != f.confirm || perm != authz.PermRollback {
				return review.ErrTampered
			}
			return guard.authorize(authz.PermApprove)(d)
		},
		Checkpointed: func(ctx context.Context, r deploy.CheckpointReceipt) error {
			_, err := st.WriteJSON(ctx, deploy.CheckpointPath(st.Root(), a.ID, r.Mgmt), r)
			return err
		}, Gate: f.gate.options(), Authorize: guard.authorize(perm), Reauthorize: guard.recheck(ctx, e, b, f.authzPath, perm), AuthorizePeer: guard.authorize(authz.PermView), Leases: guard.leases, Holder: guard.holder(a.ID), LeaseTTL: f.leaseTTL})
	executing = false
	return persistDeployment(cmd, e, layout, b, a.ID, st, devices, rep)
}

func persistDeployment(cmd *cobra.Command, e env, layout nboot.Env, b *review.Bundle, attempt string, st *store.Store, devices []ndevice.Device, rep deploy.Report) error {
	ctx := cmd.Context()
	affected := map[string]bool{}
	for _, item := range rep.Results {
		if item.Record != nil && item.Record.Sent() || item.Saved || item.Checkpoint != "" {
			e.delivery.Sent(attempt)
			affected[item.Mgmt] = true
		}
	}
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	if _, err := st.WriteJSON(persist, deploy.ReportPath(st.Root(), attempt), rep); err != nil {
		return exit(term.ExitUndecided, "执行 %s 的汇总未能保存：%v", attempt, err)
	}
	if rep.Interrupted || rep.ExecutionFailure != "" {
		affected = nil
	}
	boundaryErr := app.RecordChange(persist, layout, b.Environment, attempt, devices, time.Now().UTC(), affected)
	indexErr := e.indexChange(persist, b.ID, attempt, "reported")
	if boundaryErr != nil {
		boundaryErr = exit(term.ExitUndecided, "执行 %s 的缓存失效状态待复核：%v", attempt, boundaryErr)
	}
	return errors.Join(boundaryErr, indexErr, reportDeploy(cmd, e, attempt, rep))
}

// permissionForPlan binds a native rollback to the original ledger before authorizing it.
func permissionForPlan(ctx context.Context, plans, ledger string, b *review.Bundle) (authz.Permission, error) {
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
	defer original.Close()
	source, err := reviewed(ctx, plans, original.Plan)
	if err != nil {
		return authz.PermRollback, err
	}
	if b.Environment != source.Environment || b.Generation != source.Generation || b.ExecutionOwner != source.ExecutionOwner || b.Snapshot != source.Snapshot {
		return authz.PermRollback, review.ErrTampered
	}
	return authz.PermRollback, deploy.CheckRestore(ctx, ledger, original, source, it, b.RestoreHealth)
}

func (f *changeOptions) verify(cmd *cobra.Command, e env) error {
	ctx := cmd.Context()
	a, err := njournal.OpenAttempt(ctx, f.ledger, f.verifyID)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := reviewed(ctx, f.plans, a.Plan)
	if err != nil {
		return err
	}
	rep, err := deploy.ReadReport(ctx, f.ledger, a, b)
	if err != nil {
		return err
	}
	dial, devices, err := f.changeDialer(ctx, e, b)
	if err != nil {
		return err
	}
	result, ok := deploy.Verify(ctx, f.ledger, b, rep, a, dial)
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	now := time.Now().UTC()
	verification, err := saveVerification(persist, f.ledger, a.ID, a.Plan, result, now)
	if err != nil {
		return exit(term.ExitUndecided, "执行 %s 的复核记录未保存：%v", a.ID, err)
	}
	if ok {
		layout := nboot.Env{App: bootstrap.App, Home: e.home, Environ: e.environ}
		if err := app.RecordChange(persist, layout, b.Environment, a.ID, devices, now, nil); err != nil {
			return exit(term.ExitUndecided, "执行 %s 的缓存状态待复核：%v", a.ID, err)
		}
	}
	if jsonRequested(cmd) {
		if err := writeChange(cmd, "verify", map[string]any{"verification_id": verification, "execution_id": a.ID, "plan_id": a.Plan, "switches": result}); err != nil {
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

// saveVerification appends a payload-free verdict. It never overwrites the
// original execution report or promotes a verification into a fresh capture.
func saveVerification(ctx context.Context, root, attempt, plan string, results []deploy.Verification, at time.Time) (string, error) {
	st, err := store.OpenExisting(root)
	if err != nil {
		return "", err
	}
	type verdict struct {
		Switch string `json:"switch"`
		Status string `json:"status"`
	}
	rows := make([]verdict, 0, len(results))
	for _, r := range results {
		rows = append(rows, verdict{r.Switch, r.Status})
	}
	body, err := json.Marshal(struct {
		Execution string    `json:"execution_id"`
		Plan      string    `json:"plan_id"`
		At        time.Time `json:"verified_at"`
		Switches  []verdict `json:"switches"`
	}{attempt, plan, at, rows})
	if err != nil {
		return "", err
	}
	id := string(evidence.DigestString(string(body)))
	_, err = st.Write(ctx, filepath.Join(store.AttemptDir(root, "fabric", attempt, "fabric"), "verifications", id+".json"), body)
	return id, err
}

func outcomeText(o deploy.Outcome) string {
	switch o {
	case deploy.OutcomeVerified:
		return "已验证"
	case deploy.OutcomeSaveFailed:
		return "运行配置已验证，保存未确认"
	case deploy.OutcomeSkipped:
		return "已跳过"
	case deploy.OutcomeDrifted:
		return "配置已变化，拒绝执行"
	case deploy.OutcomeFailed:
		return "失败"
	case deploy.OutcomeUncertain:
		return "结果不确定（禁止自动重试）"
	case deploy.OutcomeDegraded:
		return "已写入但健康退化"
	default:
		return string(o)
	}
}

func reportDeploy(cmd *cobra.Command, e env, journal string, rep deploy.Report) error {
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
			if r.Outcome == deploy.OutcomeUncertain || r.Outcome == deploy.OutcomeDegraded || r.Outcome == deploy.OutcomeSaveFailed {
				return exit(term.ExitUndecided, "变更需要复核")
			}
		}
		return exit(ExitIncomplete, "下发未全部完成，请检查执行记录")
	}
	return nil
}

func deploymentNotices(rep deploy.Report) []string {
	var notices []string
	for _, target := range rep.Denied {
		notices = append(notices, "变更未获准执行 "+target)
	}
	if rep.Interrupted {
		notices = append(notices, "执行中断，显示已持久化的回执")
	} else if !rep.Decision.Allowed {
		notices = append(notices, "变更闸门拒绝："+strings.Join(rep.Decision.Refusals, "；"))
	}
	if rep.ExecutionFailure != "" {
		notices = append(notices, "执行失败 "+string(rep.ExecutionFailure))
	}
	return notices
}

func recoveryAdvice(attempt string, r deploy.SwitchResult) string {
	if r.Checkpoint == "" || r.Outcome == deploy.OutcomeVerified || r.Outcome == deploy.OutcomeSkipped {
		return ""
	}
	if r.CanPlanRestore() {
		return "生成恢复计划：fabric change --plan --rollback-from " + attempt + " --switch " + r.Mgmt
	}
	return "先只读复核 fabric change --verify " + attempt + "，凭据不足时按现场流程人工恢复"
}

func printDeploy(e env, rep deploy.Report) {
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
	for _, notice := range deploymentNotices(rep) {
		_, _ = fmt.Fprintln(w, notice)
	}
	for _, r := range rep.Results {
		line := fmt.Sprintf("  第 %d 批 %s：%s", r.Wave, r.Switch, outcomeText(r.Outcome))
		if r.Detail != "" {
			line += "（" + r.Detail + "）"
		}
		if len(r.Lost) > 0 {
			line += " 丢失：" + strings.Join(r.Lost, "、")
		}
		if advice := recoveryAdvice(rep.Attempt, r); advice != "" {
			line += " " + advice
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
	defer source.Close()
	b, err := reviewed(ctx, f.plans, source.Plan)
	if err != nil {
		return err
	}
	dial, _, err := f.changeDialer(ctx, e, b)
	if err != nil {
		return err
	}
	now := time.Now()
	record, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	actor := operator.ManagedActor(ctx)
	if actor == "" {
		actor, _ = e.lookup("USER")
	}
	if actor == "" || (f.record.requester != "" && f.record.requester != actor) {
		return fmt.Errorf("恢复计划申请人必须与当前操作人一致")
	}
	record.Requester = actor
	procedure, err := bootstrap.SaveProcedure(f.save)
	if err != nil {
		return err
	}
	restore, err := deploy.PlanRestore(ctx, f.ledger, source, b, f.rollbackSwitch, dial(f.rollbackSwitch), procedure, record, now)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(f.plans, restore.ID))
	if err != nil {
		return err
	}
	if err := review.WriteBundle(ctx, st, restore); err != nil {
		return err
	}
	if err := e.indexSavedPlan(cmd, restore.ID); err != nil {
		return err
	}
	if jsonRequested(cmd) {
		return writeJSON(cmd, reviewBundle(restore))
	}
	_, err = fmt.Fprintln(e.stdout, restore.ID, restore.Items[0].Review)
	return err
}
