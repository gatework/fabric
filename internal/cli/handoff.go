package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/term"
)

type planHandoffInfo struct {
	Owner   string `json:"owner"`
	Action  string `json:"action"`
	Message string `json:"message"`
}

// Only a saved plan can be reviewed. The ownership recorded in the plan
// decides where approval is possible, never the client that produced it.
func planHandoff(b *review.Bundle) planHandoffInfo {
	return planHandoffFor(nil, b)
}

func planHandoffFor(c *cobra.Command, b *review.Bundle) planHandoffInfo {
	h := planHandoffInfo{Owner: b.ExecutionOwner}
	args := []string{"fabric"}
	if c != nil {
		args = strings.Fields(invocationName(c))
	}
	args = append(args, "change", "--show", b.ID)
	if b.Environment != "" {
		args = append(args, "--environment", b.Environment)
	}
	if c != nil && c.Flags().Changed("plans") {
		args = append(args, "--plans", c.Flags().Lookup("plans").Value.String())
	} else if c != nil && c.Flags().Lookup("revision") != nil && c.Flags().Changed("output") {
		args = append(args, "--plans", c.Flags().Lookup("output").Value.String())
	}
	cmd := term.ShellCommand(args)
	switch b.ExecutionOwner {
	case "cli":
		h.Action = "cli_review"
		h.Message = "先审阅计划、风险和执行窗口：" + cmd + "。由获授权的 CLI 操作员确认。"
	case "motor":
		h.Action = "motor_review"
		h.Message = "先审阅本地计划：" + cmd + "。由 Motor 重新规划、审批和执行，禁止本地下发。"
	case "mixed":
		h.Action = "owner_unconfirmed"
		h.Message = "计划跨 CLI 和 Motor，禁止下发。核对 vPC 两端归属，按执行方拆分后重新规划。"
	default:
		h.Action = "owner_unconfirmed"
		h.Message = "设备执行归属未绑定，禁止下发。请核对环境和清单中的执行方后重新规划。"
	}
	return h
}
