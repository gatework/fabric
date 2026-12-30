package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/term"
)

// Resource saves authorize local publication only. Never advertise a device
// action before review, including on an unowned or mixed-owner plan.
func provisionHandoff(cmd *cobra.Command, out *review.Provisioned, receipt review.ProvisionReceipt) planHandoffInfo {
	b := out.Bundle
	switch {
	case b != nil && len(b.Refused) != 0:
		return planHandoffInfo{Action: "blocked", Message: "有设备拒绝规划，核对原因后重新预览。"}
	case !receipt.Saved:
		return previewHandoff(out)
	case b == nil || len(out.Unobserved) > 0 && receipt.PlanID == "":
		return planHandoffInfo{Action: "intent_only", Message: "只登记意图，设备状态尚未核实。"}
	case receipt.PlanID == "":
		return planHandoffInfo{Action: "unchanged", Message: "本批设备配置已满足申请，无需下发。"}
	default:
		return planHandoffFor(cmd, b)
	}
}

func previewHandoff(out *review.Provisioned) planHandoffInfo {
	b := out.Bundle
	if b == nil || len(b.Items) == 0 && len(out.Unobserved) != 0 {
		return planHandoffInfo{Action: "preview", Message: "保存后只登记意图，设备状态尚未核实。"}
	}
	if len(b.Items) == 0 {
		return planHandoffInfo{Action: "preview", Message: "设备配置已满足申请，保存时只登记意图。"}
	}
	h := planHandoffInfo{Action: "preview", Owner: b.ExecutionOwner}
	switch b.ExecutionOwner {
	case "cli":
		h.Message = "预计由 CLI 操作员审阅并确认执行。保存只登记意图和本地计划。"
	case "motor":
		h.Message = "预计由 Motor 重新规划、审批和执行。保存只登记意图和本地计划，禁止本地下发。"
	case "mixed":
		h.Action = "owner_unconfirmed"
		h.Message = "计划跨 CLI 和 Motor，禁止保存及下发。核对 vPC 两端归属，按执行方拆分申请后重新预览。"
	default:
		h.Action = "owner_unconfirmed"
		h.Message = "设备执行归属未绑定，禁止保存及下发。核对环境和设备清单的执行方后重新预览。"
	}
	return h
}

func printProvisionHandoff(w io.Writer, h planHandoffInfo) error {
	_, err := fmt.Fprintln(w, h.Message)
	return err
}

func printSaveHint(cmd *cobra.Command, w io.Writer, r review.ProvisionReceipt, snapshot string, h planHandoffInfo) error {
	if _, err := fmt.Fprintln(w, "预览完成，未写入意图与计划。"+h.Message); err != nil || h.Action == "owner_unconfirmed" {
		return err
	}
	args := strings.Fields(invocationName(cmd) + " " + strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" "))
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		switch flag.Name {
		case "dry-run", "snapshot", "save", "revision", "confirm", "idempotency-key":
			return
		case "environment", "settings", "no-settings":
		default:
			if cmd.InheritedFlags().Lookup(flag.Name) != nil {
				return
			}
		}
		key := "--" + flag.Name + "="
		if list, ok := flag.Value.(pflag.SliceValue); ok {
			for _, value := range list.GetSlice() {
				args = append(args, key+value)
			}
		} else {
			args = append(args, key+flag.Value.String())
		}
	})
	if snapshot != "" {
		args = append(args, "--snapshot", snapshot)
	}
	args = append(args, "--save", "--revision", r.Revision, "--confirm", r.PreviewDigest, "--idempotency-key", "fabric-"+r.PreviewDigest)
	_, err := fmt.Fprintln(w, "核对后运行以下命令。首次保存前可将幂等键换成唯一申请号。\n"+term.ShellCommand(args))
	return err
}
