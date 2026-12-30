package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
)

func interactiveTerminal(e env) bool {
	in, ok := e.stdin.(*os.File)
	return ok && in != nil && term.IsTerminal(int(in.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func (f *changeFlags) validateMode(cmd *cobra.Command, e env) error {
	if !f.save {
		if cmd.Flags().Changed("idempotency-key") || cmd.Flags().Changed("revision") || cmd.Flags().Changed("confirm") {
			return ncli.WithIssue(exit(ExitError, "默认仅预览，保存请显式指定 --save --revision --confirm 与 --idempotency-key"), "save", "required")
		}
		return nil
	}
	if !evidence.Digest(f.revision).Valid() {
		reason := "invalid_value"
		if f.revision == "" {
			reason = "required"
		}
		return ncli.WithIssue(exit(ExitError, "--save 需要 --revision 指定预览回执中的 64 位小写 SHA-256"), "revision", reason)
	}
	if !evidence.Digest(f.confirm).Valid() {
		reason := "invalid_value"
		if f.confirm == "" {
			reason = "required"
		}
		return ncli.WithIssue(exit(ExitError, "--save 需要 --confirm 指定预览回执的 preview_digest，必须是 64 位小写 SHA-256"), "confirm", reason)
	}
	if strings.TrimSpace(f.idempotency) == "" {
		// A managed operation already binds its revision and authenticated
		// actor to a stable key. Shell automation must supply a request ID.
		if cmd.Flags().Changed("idempotency-key") || !e.linked && (jsonRequested(cmd) || !interactiveTerminal(e)) {
			return ncli.WithIssue(exit(ExitError, "脚本保存须指定非空 --idempotency-key，同一请求重试请保持原键"), "idempotency-key", "required")
		}
	}
	return nil
}

func resourceParameters(cmd *cobra.Command) map[string][]string {
	// Capture parsed input before allocation. Domain zero values mean
	// automatic allocation and cannot be encoded as real VLANs or VNIs.
	values := make(map[string][]string)
	cmd.NonInheritedFlags().VisitAll(func(flag *pflag.Flag) {
		if !flag.Changed {
			return
		}
		switch flag.Name {
		case "intent", "file", "json", "format", "idempotency-key", "output", "save", "revision", "dry-run", "confirm", "snapshot":
			return
		}
		if v, ok := flag.Value.(pflag.SliceValue); ok {
			values[flag.Name] = v.GetSlice()
		} else {
			values[flag.Name] = []string{flag.Value.String()}
		}
	})
	return values
}

func (f *changeFlags) checkPreview(cmd *cobra.Command, e env, file reviewedIntent, record governance.Record, sheet *provision.AssignmentSheet, out *review.Provisioned) (review.ProvisionReceipt, error) {
	r := review.ProvisionReceipt{Revision: file.revision}
	source, err := filepath.Abs(file.path)
	if err != nil {
		return r, err
	}
	input := review.PreviewInput{
		Environment: e.provisionEnvironment(cmd), Operation: cmd.CommandPath(),
		Source: evidence.DigestOf([]byte(source)), Revision: file.revision, Snapshot: snapshotDigest(f.snapshot),
		Parameters: resourceParameters(cmd), Sheet: sheet, Record: record,
	}
	if out.Bundle != nil && len(out.Bundle.Items) != 0 {
		root, err := filepath.Abs(f.planRoot(cmd))
		if err != nil {
			return r, err
		}
		input.PlanStore = evidence.DigestOf([]byte(root))
	}
	r.PreviewDigest, err = out.PreviewDigest(input)
	if err != nil || !f.save {
		return r, err
	}
	h := provisionHandoff(cmd, out, r)
	if h.Action == "owner_unconfirmed" {
		return r, refuseSave(cmd, "owner_unconfirmed", h)
	}
	if ncli.ConfirmDigest(evidence.Digest(r.PreviewDigest), f.confirm) != nil {
		return r, refuseSave(cmd, "preview_changed", planHandoffInfo{
			Action: "preview_again", Message: "申请、目标、快照、执行归属或计划与原预览不一致。未保存，请重新预览并核对。"})
	}
	return r, nil
}

func refuseSave(cmd *cobra.Command, code string, h planHandoffInfo) error {
	if jsonRequested(cmd) {
		if err := writeJSON(cmd, map[string]any{"saved": false, "committed": false, "confirmed": false,
			"code": code, "message": h.Message, "handoff": h}); err != nil {
			return err
		}
	}
	return exit(ExitIncomplete, "%s", h.Message)
}

// Resolve retries before checking the current revision or planning again.
// A saved receipt is historical evidence, never permission to apply a plan.
func (f *changeFlags) submission(cmd *cobra.Command, e env, sheet *provision.AssignmentSheet) (review.SaveKey, bool, error) {
	if len(f.idempotency) > 160 {
		return review.SaveKey{}, false, ncli.WithIssue(exit(ExitError, "幂等键超过 160 字节"), "idempotency-key", "invalid_value")
	}
	actor := operator.ManagedActor(cmd.Context())
	if actor == "" {
		actor = "uid-" + strconv.Itoa(os.Geteuid())
	}
	k, err := review.NewSaveKey(e.provisionEnvironment(cmd), actor, f.idempotency, []any{
		cmd.CommandPath(), f.revision, f.confirm, f.planRoot(cmd), snapshotDigest(f.snapshot), resourceParameters(cmd), sheet,
	})
	if err != nil {
		return k, false, err
	}
	k.PreviewDigest = f.confirm
	r, found, err := review.SavedProvision(cmd.Context(), f.intent, f.planRoot(cmd), k)
	if errors.Is(err, review.ErrSaveConflict) {
		return k, true, ncli.WithIssue(exit(ExitError, "同一幂等键的输入已改变"), "idempotency-key", "input_conflict")
	}
	if !found {
		return k, false, err
	}
	return k, true, e.replayProvision(cmd, r, err)
}

func (f *changeFlags) saveConfirmed(cmd *cobra.Command, e env, k review.SaveKey, file reviewedIntent, out *review.Provisioned) (review.ProvisionReceipt, error) {
	r, err := review.SaveProvisionFor(cmd.Context(), k, file.path, f.planRoot(cmd), file.original, out.Intent, out.Bundle)
	if r.Replayed {
		return r, e.replayProvision(cmd, r, err)
	}
	return r, e.finishProvision(cmd, r, err)
}

func (e env) replayProvision(cmd *cobra.Command, r review.ProvisionReceipt, err error) error {
	if err == nil && r.PlanID != "" && !r.Indexed {
		r.Phase = "plan_index"
		err = review.ErrSavePending
	}
	if err != nil {
		return e.finishProvision(cmd, r, err)
	}
	r.Replayed = true
	if jsonRequested(cmd) {
		return writeJSON(cmd, struct {
			review.ProvisionReceipt
			Handoff planHandoffInfo `json:"handoff"`
		}{r, planHandoffInfo{Action: "receipt_only", Message: "历史保存回执，仅供核对。执行前须重新审阅有效计划和归属。"}})
	}
	_, err = fmt.Fprintln(e.stdout, "已保存，返回原提交回执", r.RequestID, r.IntentDigest, r.PlanID)
	return err
}
