package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/internal/rollout"
)

// changeOptions binds each operation once. The selected action determines which
// options and configuration defaults have meaning for this invocation.
type changeOptions struct {
	planRequested, repairIndex         bool
	showID, applyID, verifyID          string
	rollbackFrom, confirm              string
	rollbackSwitch                     netip.Addr
	plans, ledger, format              string
	fleet                              fleetFlags
	baseline, region                   string
	switches                           []string
	prune, saveStartup, savePlan, live bool
	strategy                           rollout.Strategy
	record                             recordFlags
	gate                               gateFlags
	authzPath                          string
	leaseTTL                           time.Duration
}

func newChange(e env) *cobra.Command {
	var f changeOptions
	c := &cobra.Command{
		Use: "change", Short: "规划、审阅、执行及复核设备变更",
		Long: "用 --plan 离线预览，增加 --save-plan 才保存计划，--show 审阅计划或执行记录，--apply 下发已确认的计划，--verify 只读复核一次执行。恢复原生 checkpoint 时，用 --plan --save-plan --live --rollback-from 生成独立的恢复计划。",
		Example: "  fabric change --plan --snapshot SNAPSHOT_ID --intent intent.yaml\n" +
			"  fabric change --plan --save-plan --snapshot SNAPSHOT_ID --intent intent.yaml\n  fabric change --show PLAN_ID\n  fabric change --apply PLAN_ID --confirm PLAN_ID\n" +
			"  fabric change --verify EXECUTION_ID\n  fabric change --plan --save-plan --live --rollback-from EXECUTION_ID --switch 192.0.2.1",
		Args: f.validate,
		RunE: func(cmd *cobra.Command, _ []string) error {
			options := f
			if cmd.Flags().Changed("journal") {
				options.ledger = nboot.VersionedDir(f.ledger)
			}
			if cmd.Flags().Changed("plans") {
				options.plans = nboot.VersionedDir(f.plans)
			}
			changeEnv := e
			changeEnv.environmentName, _ = cmd.Flags().GetString("environment")
			switch {
			case f.rollbackFrom != "":
				return options.planRollback(cmd, changeEnv)
			case f.planRequested:
				return options.plan(cmd, changeEnv)
			case f.showID != "":
				return options.show(cmd, changeEnv)
			case f.applyID != "":
				return options.apply(cmd, changeEnv)
			default:
				return options.verify(cmd, changeEnv)
			}
		},
	}
	flags := c.Flags()
	flags.BoolVar(&f.planRequested, "plan", false, "预览变更计划，默认不保存")
	flags.BoolVar(&f.repairIndex, "repair-index", false, "校验已保存的计划并恢复所属环境索引，与 --show PLAN_ID 一起使用")
	flags.StringVar(&f.showID, "show", "", "离线审阅计划或执行记录 `REF`")
	flags.StringVar(&f.applyID, "apply", "", "执行 `PLAN_ID`，须用 --confirm 确认完整摘要")
	flags.StringVar(&f.verifyID, "verify", "", "按 `EXECUTION_ID` 实时只读复核设备状态并保存回执")
	flags.StringVar(&f.rollbackFrom, "rollback-from", "", "用 --plan --save-plan --live 和 --switch IP 为 `EXECUTION_ID` 生成恢复计划")
	flags.StringVar(&f.plans, "plans", "plans", "旧选项，已审计划位置由环境管理")
	flags.StringVar(&f.ledger, "journal", "executions", "旧选项，执行记录位置由环境管理")
	flags.StringVar(&f.format, "format", "text", "text、json 或执行复盘 markdown")
	flags.StringVar(&f.confirm, "confirm", "", "执行时须提供已审计划的完整 `DIGEST`")
	flags.StringVar(&f.authzPath, "authz", "", "执行时使用的设备权限策略")
	flags.DurationVar(&f.leaseTTL, "lease-ttl", time.Hour, "执行时的设备租约时长")
	f.bindPlan(c)
	f.gate.bind(c)
	c.MarkFlagsMutuallyExclusive("plan", "show", "apply", "verify")
	ncli.DescribeChangeActions(c, nil, []string{"confirm"})
	ncli.SetChoices(flags.Lookup("format"), "text", "json", "markdown")
	ncli.SetFlagContract(flags.Lookup("rollback-from"), ncli.FlagContract{Requires: []string{"plan", "switch", "save-plan", "live"}, Effect: "verify+plan+save"})
	ncli.SetFlagContract(flags.Lookup("save-plan"), ncli.FlagContract{Requires: []string{"plan"}, Effect: "plan+save"})
	ncli.SetFlagContract(flags.Lookup("save-startup"), ncli.FlagContract{Requires: []string{"plan"}})
	ncli.SetFlagContract(flags.Lookup("live"), ncli.FlagContract{Requires: []string{"rollback-from"}, Effect: "verify"})
	ncli.SetFlagContract(flags.Lookup("repair-index"), ncli.FlagContract{Requires: []string{"show"}, Effect: "operator"})
	return c
}

func (f *changeOptions) bindPlan(c *cobra.Command) {
	f.fleet.bindInputs(c)
	flags := c.Flags()
	flags.StringVar(&f.baseline, "baseline", "", "规划时同时纠正的基线文件")
	flags.StringVar(&f.region, "region", "", "只规划一个区域")
	flags.StringSliceVar(&f.switches, "switch", nil, "只规划指定的交换机；恢复计划须指定一个原执行中的管理地址")
	flags.BoolVar(&f.savePlan, "save-plan", false, "将有变更且校验通过的计划保存到本地供审阅")
	flags.BoolVar(&f.saveStartup, "save-startup", false, "计划中包含执行并验证成功后保存设备启动配置的步骤")
	flags.BoolVar(&f.live, "live", false, "明确允许恢复规划实时只读回查原执行设备")
	flags.Bool("save", false, "已移除")
	_ = flags.MarkHidden("save")
	flags.BoolVar(&f.prune, "prune", false, "规划删除意图中未声明的 fabric 对象")
	flags.IntVar(&f.strategy.WaveSize, "wave-size", 4, "每批 leaf 数量上限")
	flags.BoolVar(&f.strategy.NoCanary, "no-canary", false, "不单独先变更一台金丝雀 leaf")
	f.record.bind(c)
}

func (f *changeOptions) validate(cmd *cobra.Command, args []string) error {
	if f.planRequested && cmd.Flags().Changed("rollback-from") {
		ncli.SetResultSchema(cmd, "fabric.change.rollback_plan.v1")
	} else if f.planRequested && !f.savePlan {
		ncli.SetResultSchema(cmd, "fabric.change.plan_preview.v1")
	}
	if err := cobra.NoArgs(cmd, args); err != nil {
		return err
	}
	if err := cmd.ValidateFlagGroups(); err != nil {
		return err
	}
	if !f.planRequested && f.showID == "" && f.applyID == "" && f.verifyID == "" {
		return fmt.Errorf("%w: 请选择 --plan、--show、--apply 或 --verify", ncli.ErrUsage)
	}
	if err := f.validateOptions(cmd); err != nil {
		return err
	}
	if f.showID != "" && !evidence.Digest(f.showID).Valid() && !validExecutionID(f.showID) {
		return fmt.Errorf("%w: --show 需要完整计划摘要或执行 ID", ncli.ErrUsage)
	}
	if f.repairIndex && !evidence.Digest(f.showID).Valid() {
		return fmt.Errorf("%w: --repair-index 需要 --show PLAN_ID", ncli.ErrUsage)
	}
	if f.verifyID != "" && !validExecutionID(f.verifyID) {
		return fmt.Errorf("%w: --verify 需要完整执行 ID", ncli.ErrUsage)
	}
	if cmd.Flags().Changed("rollback-from") {
		if !validExecutionID(f.rollbackFrom) || len(f.switches) != 1 {
			return fmt.Errorf("%w: --rollback-from 需要执行 ID 和一个 --switch 管理地址", ncli.ErrUsage)
		}
		addr, err := netip.ParseAddr(f.switches[0])
		if err != nil {
			return fmt.Errorf("%w: --switch 需要有效的管理地址", ncli.ErrUsage)
		}
		f.rollbackSwitch = addr
	}
	if f.format != "text" && f.format != "json" && !(f.format == "markdown" && f.showID != "" && !evidence.Digest(f.showID).Valid()) {
		return fmt.Errorf("%w: 输出格式 %q 不适用于所选操作", ncli.ErrUsage, f.format)
	}
	if f.applyID != "" {
		return f.validateApply()
	}
	return nil
}

func (f *changeOptions) validateApply() error {
	if f.leaseTTL <= 0 {
		return fmt.Errorf("%w: --lease-ttl 必须为正时长", ncli.ErrUsage)
	}
	if err := ncli.ConfirmDigest(evidence.Digest(f.applyID), f.confirm); err != nil {
		if errors.Is(err, evidence.ErrInvalid) {
			return fmt.Errorf("%w: --apply 和 --confirm 需要完整摘要", ncli.ErrUsage)
		}
		return err
	}
	return nil
}

// The journal encodes its 16-byte execution IDs as lowercase hexadecimal.
func validExecutionID(id string) bool {
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

func (f *changeOptions) validateOptions(cmd *cobra.Command) error {
	if cmd.Flags().Changed("save") {
		return fmt.Errorf("%w: --save 已移除，保存本地计划用 --save-plan，计划包含设备启动配置保存步骤用 --save-startup", ncli.ErrUsage)
	}
	if cmd.Flags().Changed("rollback-from") && (!f.live || !f.savePlan) {
		return fmt.Errorf("%w: --rollback-from 需要 --plan --save-plan --live，实时只读回查设备并保存独立恢复计划", ncli.ErrUsage)
	}
	groups := []struct {
		allowed bool
		flags   string
	}{
		{f.planRequested, "rollback-from switch save-plan save-startup ticket requester reason window tz ttl"},
		{f.planRequested && f.rollbackFrom != "", "live"},
		{f.planRequested && f.rollbackFrom == "", "snapshot intent subnet-bits baseline region prune wave-size no-canary"},
		{f.applyID != "", "confirm authz lease-ttl ack-risk emergency emergency-reason require-ticket"},
		{false, "env-file"},
	}
	for _, group := range groups {
		if group.allowed {
			continue
		}
		for name := range strings.FieldsSeq(group.flags) {
			if cmd.Flags().Changed(name) {
				return fmt.Errorf("%w: --%s 不适用于所选变更操作", ncli.ErrUsage, name)
			}
		}
	}
	if f.gate.emergency != (strings.TrimSpace(f.gate.reason) != "") {
		return fmt.Errorf("%w: --emergency 与非空 --emergency-reason 需同时使用", ncli.ErrUsage)
	}
	return nil
}

func writeChange(cmd *cobra.Command, action string, result any) error {
	return ncli.WriteResult(cmd.OutOrStdout(), "fabric.change."+action+".v1", result, nil)
}
