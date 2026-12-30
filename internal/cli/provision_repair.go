package cli

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/review"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func (e env) provisionEnvironment(cmd *cobra.Command) string {
	name, _ := cmd.Flags().GetString("environment")
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	return cmp.Or(e.operatorNetwork, name, layout.EnvironmentName(nil))
}

type pendingProvision struct {
	review.ProvisionReceipt
	Indexed     bool     `json:"indexed"`
	Code        string   `json:"code"`
	Message     string   `json:"message"`
	RepairRoute []string `json:"repair_route"`
	DoNotRetry  bool     `json:"do_not_retry"`
}

// finishProvision keeps the commit receipt even when indexing fails. Replaying
// the original save could allocate again and must never be the repair action.
func (e env) finishProvision(cmd *cobra.Command, r review.ProvisionReceipt, err error) error {
	if !r.Committed {
		return intentSaveError(cmd, err)
	}
	e.environmentName = e.provisionEnvironment(cmd)
	if err == nil && r.PlanID != "" {
		err = e.indexChange(cmd.Context(), r.PlanID, "", "")
		if err != nil {
			r.Phase = "plan_index"
		}
	}
	if err == nil && r.RequestID != "" && (r.PlanID != "" || cmd.Name() == "repair") {
		intent, _ := cmd.Flags().GetString("intent")
		err = review.RecordPublication(cmd.Context(), intent, r)
		if err != nil {
			r.Phase = "receipt_sync"
		}
	}
	if err == nil {
		return nil
	}
	return e.reportPending(cmd, r, err)
}

func (e env) reportPending(cmd *cobra.Command, r review.ProvisionReceipt, err error) error {
	code := "intent_publish_pending"
	if r.Phase == "plan_index" {
		code = "plan_index_pending"
	}
	if r.Phase == "manifest_verify" {
		code = "plan_recovery_refused"
	}
	message := "意图已提交，禁止重复保存。请核对回执并仅修复发布状态"
	route := append(strings.Fields(invocationName(cmd)), "intent", "repair", "--environment", e.environmentName, "--revision", r.Revision, "--intent-digest", r.IntentDigest)
	if r.RequestID != "" {
		route = append(route, "--save-id", r.RequestID)
	}
	if r.PlanID != "" {
		route = append(route, "--plan-id", r.PlanID)
	}
	if !e.linked && e.operatorNetwork == "" && operator.ManagedActor(cmd.Context()) == "" {
		for _, name := range []string{"intent", "settings", "plans", "output"} {
			if flag := cmd.Flags().Lookup(name); flag != nil && flag.Changed {
				if name == "output" {
					name = "plans"
				}
				route = append(route, "--"+name, flag.Value.String())
			}
		}
		if disabled, _ := cmd.Flags().GetBool("no-settings"); disabled {
			route = append(route, "--no-settings")
		}
	}
	if jsonRequested(cmd) {
		if writeErr := writeJSON(cmd, pendingProvision{ProvisionReceipt: r, Code: code, Message: message, RepairRoute: route, DoNotRetry: true}); writeErr != nil {
			return writeErr
		}
	} else {
		_, _ = fmt.Fprintf(e.stderr, "%s (%s) %q\n%v\n", message, r.Phase, route, err)
	}
	return term.WithIssue(exit(ExitIncomplete, "%s", message), term.Issue{Code: code})
}

func newIntentRepair(e env) *cobra.Command {
	var intent, plans string
	var expected review.ProvisionReceipt
	c := &cobra.Command{Use: "repair", Short: "按保存回执验证意图、恢复已提交的计划发布和索引，不重复分配或下发", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if e.linked || e.operatorNetwork != "" || operator.ManagedActor(cmd.Context()) != "" {
				return errors.New("保存恢复仅限本地操作员")
			}
			root := plans
			if cmd.Flags().Changed("plans") {
				root = nboot.VersionedDir(plans)
			}
			r, err := review.RepairProvision(cmd.Context(), intent, root, e.provisionEnvironment(cmd), expected)
			if err := e.finishProvision(cmd, r, err); err != nil {
				return err
			}
			if jsonRequested(cmd) {
				r.Indexed = r.PlanID != ""
				return writeJSON(cmd, r)
			}
			_, _ = fmt.Fprintln(e.stdout, "已核验保存结果", r.IntentDigest, r.PlanID)
			return nil
		}}
	flags := c.Flags()
	flags.StringVar(&intent, "intent", "", "已更新的意图文件")
	flags.StringVar(&plans, "plans", "plans", "旧选项，计划位置由环境管理")
	flags.StringVar(&expected.Revision, "revision", "", "原意图 SHA-256")
	flags.StringVar(&expected.IntentDigest, "intent-digest", "", "新意图 SHA-256")
	flags.StringVar(&expected.RequestID, "save-id", "", "保存回执中的请求摘要")
	flags.StringVar(&expected.PlanID, "plan-id", "", "回执中的计划 ID")
	for _, name := range []string{"intent", "revision", "intent-digest"} {
		_ = c.MarkFlagRequired(name)
	}
	return c
}
