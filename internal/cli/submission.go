package cli

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/operator"
)

// Resolve retries before checking the current revision or planning again.
// A saved receipt is historical evidence, never permission to apply a plan.
func (f *changeFlags) submission(cmd *cobra.Command, e env, sheet any) (review.SaveKey, bool, error) {
	if f.idempotency == "" && f.revision == "" {
		return review.SaveKey{}, false, nil
	}
	if len(f.idempotency) > 160 {
		return review.SaveKey{}, false, exit(ExitError, "幂等键超过长度限制")
	}
	actor := operator.ManagedActor(cmd.Context())
	if actor == "" {
		actor = "uid-" + strconv.Itoa(os.Geteuid())
	}
	// Capture parsed input before allocation. Domain zero values mean
	// automatic allocation and cannot be encoded as real VLANs or VNIs.
	values := make(map[string][]string)
	cmd.NonInheritedFlags().VisitAll(func(flag *pflag.Flag) {
		if !flag.Changed {
			return
		}
		switch flag.Name {
		case "intent", "file", "json", "idempotency-key", "output":
			return
		}
		if v, ok := flag.Value.(pflag.SliceValue); ok {
			values[flag.Name] = v.GetSlice()
		} else {
			values[flag.Name] = []string{flag.Value.String()}
		}
	})
	k, err := review.NewSaveKey(e.provisionEnvironment(cmd), actor, f.idempotency, []any{cmd.CommandPath(), f.revision, f.planRoot(cmd), snapshotDigest(f.snapshot), values, sheet})
	if err != nil {
		return k, false, err
	}
	r, found, err := review.SavedProvision(cmd.Context(), f.intent, f.planRoot(cmd), k)
	if errors.Is(err, review.ErrSaveConflict) {
		return k, true, exit(ExitError, "同一幂等键的输入已改变")
	}
	if !found {
		return k, false, err
	}
	if err == nil && r.PlanID != "" && !r.Indexed {
		r.Phase = "plan_index"
		err = review.ErrSavePending
	}
	if err != nil {
		return k, true, e.finishProvision(cmd, r, err)
	}
	if jsonRequested(cmd) {
		return k, true, writeJSON(cmd, r)
	}
	_, err = fmt.Fprintln(e.stdout, "已保存，返回原提交回执", r.RequestID, r.IntentDigest, r.PlanID)
	return k, true, err
}
