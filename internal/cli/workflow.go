package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/app"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func newWorkflow(e env) *cobra.Command { return newWorkflowCommand(e, false) }

func newWorkflowCommand(e env, refresh bool) *cobra.Command {
	var digest string
	var submit bool
	var q app.WorkflowRequest
	var fields []string
	var key string
	var detail bool
	c := &cobra.Command{Use: "workflow [任务] [对象] [目的]", Short: "按对象查状态、端口、路径、邻接、网关及维护影响，自动选取同范围批次",
		Long:    "省略任务时查看 status。支持 status、locate、path、impact、peers 和 gateway。只读已授权证据。可带原批次和新批次重算，设备复核不代表业务复测。\n脚本使用 --json，遇到多个候选会返回选择列表。",
		Example: "  fabric workflow locate 192.0.2.10 --allow-field ip\n  fabric workflow path 192.0.2.10 192.0.2.20 --allow-field ip\n  fabric workflow impact LEAF01 --allow-field hostname\n  fabric workflow status --collection-id NEW --previous-collection-id OLD --json",
		Args:    cobra.MaximumNArgs(3)}
	f := c.Flags()
	if !refresh {
		f.BoolVar(&q.Recheck, "recheck", false, "以原任务引用对照最新可见批次，仅读已有证据")
	}
	f.StringVar(&q.ContextRef, "context-ref", "", "沿用固定批次、任务与筛选范围")
	if refresh {
		c.Use = "workflow-refresh [任务] [对象] [目的]"
		c.Short = "预览原任务完整范围，明确提交后采集并复核"
		c.Long = "仅预览原任务所需的设备和维度。核对摘要后用 --submit --digest 明确授权只读采集。"
		c.Example = "  fabric workflow-refresh --context-ref REF\n  fabric workflow-refresh --context-ref REF --submit --digest DIGEST"
		f.BoolVar(&submit, "submit", false, "明确授权按预览只读采集并复核")
		f.StringVar(&digest, "digest", "", "核对过的补采预览摘要")
	} else {
		f.StringVar(&q.AccessCursor, "access-cursor", "", "查看其余接入明细")
	}
	f.BoolVar(&detail, "detail", false, "展开证据和明细")
	f.StringVar(&q.Region, "region", "", "限定区域")
	f.StringVar(&q.VRF, "vrf", "", "限定 VRF")
	f.IntVar(&q.VLAN, "vlan", 0, "限定 VLAN")
	f.IntVar(&q.VNI, "vni", 0, "限定 VNI")
	f.StringVar(&q.SourceID, "source-id", "", "选定路径源对象引用")
	f.StringVar(&q.TargetID, "target-id", "", "选定终端或设备引用")
	f.StringVar(&q.Collection, "collection-id", "", "固定批次，默认选择授权范围内的最近批次")
	f.StringVar(&q.Previous, "previous-collection-id", "", "重新核查时指定原批次")
	if !refresh {
		f.StringVar(&q.RefreshCursor, "refresh-cursor", "", "查看其余补采范围")
		f.StringVar(&q.Cursor, "cursor", "", "同对象、同批次的下一页")
	}
	if refresh {
		f.IntVar(&q.Limit, "limit", 20, "页大小（1 到 100）")
	} else {
		f.IntVar(&q.Limit, "limit", 5, "每页 1 到 100 项，明细默认 20 项")
	}
	f.StringVar(&key, "identity-key-file", "", "已有私有身份密钥文件")
	f.StringSliceVar(&fields, "allow-field", nil, "允许指定明文字段 ip、mac、hostname、interface_description")
	bindArea(c, e, "region", "fabric")
	if refresh {
		ncli.SetCommandScope(c, "collect", "environment")
		ncli.SetResultSchema(c, "fabric.workflow.refresh.v1")
	} else {
		ncli.SetCommandScope(c, "offline_read", "environment")
		ncli.SetResultSchema(c, "fabric.workflow.v1")
	}
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if refresh && (submit != (digest != "") || f.Changed("digest") != submit || f.Changed("submit") != submit) {
			return ncli.ErrUsage
		}
		if !refresh && len(args) == 0 && !f.Changed("context-ref") {
			args = []string{"status"}
		}
		if err := parseWorkflowArgs(f, args, &q); err != nil {
			return err
		}
		if refresh {
			return runWorkflowRefresh(cmd, e, q, key, fields, digest, detail)
		}
		return runWorkflow(cmd, e, q, key, fields, detail)
	}
	return c
}

func parseWorkflowArgs(f *pflag.FlagSet, args []string, q *app.WorkflowRequest) error {
	if f.Changed("context-ref") {
		if strings.TrimSpace(q.ContextRef) == "" || len(args) != 0 {
			return ncli.ErrUsage
		}
		overrides := []string{"region", "fabric", "vlan", "vni", "limit", "vrf", "source-id", "target-id", "collection-id", "previous-collection-id"}
		if slices.ContainsFunc(overrides, f.Changed) {
			return ncli.ErrUsage
		}
		q.Limit = 0
	} else {
		if len(args) == 0 {
			return ncli.ErrUsage
		}
		q.Task = args[0]
		args = args[1:]
		if q.Task == "path" && q.SourceID == "" && len(args) > 0 {
			q.Source, args = args[0], args[1:]
		}
		if len(args) == 1 && q.TargetID == "" {
			q.Target = args[0]
		} else if len(args) > 0 {
			return ncli.ErrUsage
		}
		if q.Limit < 1 || f.Changed("vlan") && q.VLAN == 0 || f.Changed("vni") && q.VNI == 0 {
			return ncli.ErrUsage
		}
	}
	for _, name := range []string{"collection-id", "previous-collection-id", "source-id", "target-id", "vrf", "cursor", "refresh-cursor", "access-cursor"} {
		if f.Changed(name) && strings.TrimSpace(f.Lookup(name).Value.String()) == "" {
			return ncli.ErrUsage
		}
	}
	return nil
}

// Ordinary personal queries use the same pinned workflow where a
// stable local identity exists. Respect explicit sources and
// specialist filters instead of losing them in a narrower projection.
func bindDailyWorkflows(root *cobra.Command, e env) {
	for _, name := range []string{"status", "locate", "path", "impact", "peers", "gateway"} {
		c, _, err := root.Find([]string{name})
		if err != nil || c == root {
			continue
		}
		f := c.Flags()
		bindWorkflowDetail(f)
		f.Bool("direct", false, "直接查询原始视图，跳过自动批次工作流（保留原 JSON 结构）")
		prior := c.RunE
		c.RunE = func(cmd *cobra.Command, args []string) error {
			key := dailyKey(cmd, e)
			if key == "" {
				return prior(cmd, args)
			}
			q := app.WorkflowRequest{Task: name}
			if len(args) > 0 {
				q.Target = args[len(args)-1]
			}
			if len(args) > 1 {
				q.Source = args[0]
			}
			if err := dailyFilters(f, &q); err != nil {
				return err
			}
			detail, _ := f.GetBool("detail")
			return runWorkflow(cmd, e, q, key, []string{"ip", "mac", "hostname"}, detail)
		}
	}
}

func bindWorkflowDetail(f *pflag.FlagSet) {
	if f.Lookup("detail") != nil {
		return
	}
	if verbose := f.Lookup("verbose"); verbose != nil {
		f.Var(verbose.Value, "detail", "展开专业明细")
		f.Lookup("detail").NoOptDefVal = "true"
		return
	}
	f.Bool("detail", false, "展开逐跳检查")
}

func dailyFilters(f *pflag.FlagSet, q *app.WorkflowRequest) error {
	q.Region, _ = f.GetString("region")
	q.VRF, _ = f.GetString("vrf")
	if f.Changed("vrf") && strings.TrimSpace(q.VRF) == "" {
		return ncli.WithIssue(ncli.ErrUsage, "vrf", "invalid_value")
	}
	if f.Changed("vlan") {
		vlan, err := fabric.ParseVLAN(f.Lookup("vlan").Value.String())
		if err != nil {
			return ncli.WithIssue(ncli.ErrUsage, "vlan", "invalid_value")
		}
		q.VLAN = int(vlan)
	}
	if f.Changed("vni") {
		vni, err := fabric.ParseVNI(f.Lookup("vni").Value.String())
		if err != nil {
			return ncli.WithIssue(ncli.ErrUsage, "vni", "invalid_value")
		}
		q.VNI = int(vni)
	}
	return nil
}

func dailyKey(cmd *cobra.Command, e env) string {
	if !dailyEligible(cmd, e) {
		return ""
	}
	_, path, err := riskStore(cmd, e)
	if err != nil {
		return ""
	}
	key := identityFile(e, path)
	if _, err = os.Stat(key); errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return key
}

func dailyEligible(cmd *cobra.Command, e env) bool {
	if e.linked || e.operatorNetwork != "" || op.DeviceAuthorization(cmd.Context()) != nil {
		return false
	}
	if _, ok := op.CallerFrom(cmd.Context()); ok {
		return false
	}
	if val, _ := cmd.Flags().GetString("snapshot"); val != "" {
		return false
	}
	ok := true
	cmd.Flags().Visit(func(f *pflag.Flag) {
		switch f.Name {
		case "direct":
			if f.Value.String() == "true" {
				ok = false
			}
		case "format", "json", "environment", "region", "fabric", "vrf", "vni", "vlan", "detail", "offline", "no-settings":
		case "src-region", "dst-region":
			if common, _ := cmd.Flags().GetString("region"); common == "" || common != f.Value.String() {
				ok = false
			}
		default:
			ok = false
		}
	})
	return ok
}

func runWorkflow(cmd *cobra.Command, e env, q app.WorkflowRequest, key string, fields []string, detail bool) error {
	name, path, err := riskStore(cmd, e)
	if err != nil {
		return err
	}
	q.Environment = name
	if q.ContextRef == "" && !cmd.Flags().Changed("limit") {
		q.Limit = 5
		if detail {
			q.Limit = 20
		}
	}
	caller, err := workflowCaller(e, path, name, key, fields)
	if err != nil {
		return err
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	ctx := op.WithCaller(cmd.Context(), caller)
	for {
		if err := q.BindBoundaries(ctx, layout); err != nil {
			return err
		}
		result, err := app.ReadWorkflow(ctx, path, q)
		if errors.Is(err, op.ErrArguments) {
			return ncli.ErrUsage
		}
		if errors.Is(err, op.ErrDenied) {
			if q.ContextRef != "" {
				return fmt.Errorf("任务引用不可用，请核对原身份、字段许可和任务有效期，再从原问题重新查询: %w", err)
			}
			return fmt.Errorf("请核对环境及 --allow-field 对应的字段授权: %w", err)
		}
		if err != nil {
			return err
		}
		if q.ContextRef != "" && len(result.Candidates) > 0 {
			q, err = app.ResolveWorkflow(ctx, q)
			if err != nil {
				return err
			}
			q.Cursor, q.RefreshCursor, q.AccessCursor = "", "", ""
		}
		again, err := showWorkflow(cmd, e, &q, result, detail)
		if err != nil {
			return err
		}
		if again {
			continue
		}
		if code := term.ExitStatus(result.Status()); code != 0 {
			return exit(code, "")
		}
		return nil
	}
}

func workflowCaller(e env, path, name, key string, fields []string) (op.Caller, error) {
	grants := map[string]bool{}
	for _, field := range fields {
		if !op.IsIdentityField(field) {
			return op.Caller{}, ncli.ErrUsage
		}
		grants[field] = true
	}
	if key == "" {
		key = identityFile(e, path)
	}
	caller, err := app.LocalCaller(name, key, grants)
	if err != nil {
		return op.Caller{}, fmt.Errorf("请用 --identity-key-file 指定已有的身份密钥或配置 GATEWORK_IDENTITY_KEY_FILE: %w", err)
	}
	return caller, nil
}

func showWorkflow(cmd *cobra.Command, e env, q *app.WorkflowRequest, result app.WorkflowResult, detail bool) (bool, error) {
	if jsonRequested(cmd) {
		_, request := e.delivery.Output.Correlation()
		return false, term.WriteOutcome(e.stdout, result.Document(request, false))
	}
	if err := renderWorkflowQuery(cmd, e.stdout, result, detail, *q); err != nil {
		return false, err
	}
	pick, err := promptSelection(e, len(result.Candidates))
	if err != nil || pick == 0 {
		return false, err
	}
	*q = workflowSelection(*q, result, result.Candidates[pick-1].ID)
	return true, nil
}

func promptSelection(e env, count int) (int, error) {
	if count < 2 || e.linked || e.operatorNetwork != "" || !interactiveTerminal(e) {
		return 0, nil
	}
	if err := term.Printf(e.stderr, "请选择编号，回车保留待核 > "); err != nil {
		return 0, err
	}
	line, err := bufio.NewReader(io.LimitReader(e.stdin, 32)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	if errors.Is(err, io.EOF) || strings.TrimSpace(line) == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > count {
		return 0, ncli.ErrUsage
	}
	return n, nil
}

// RenderWorkflow prints a bounded, conclusion-first summary common to both CLIs.
func RenderWorkflow(out io.Writer, w app.WorkflowResult, detail bool) error {
	return renderWorkflow(nil, out, w, detail)
}

func renderWorkflow(cmd *cobra.Command, out io.Writer, w app.WorkflowResult, detail bool) error {
	q := app.WorkflowRequest{Region: w.Scope.Region, VRF: w.Scope.VRF, VLAN: w.Scope.VLAN, VNI: w.Scope.VNI}
	return renderWorkflowQuery(cmd, out, w, detail, q)
}

func renderWorkflowQuery(cmd *cobra.Command, out io.Writer, w app.WorkflowResult, detail bool, q app.WorkflowRequest) error {
	var b strings.Builder
	line := func(pattern string, args ...any) { fmt.Fprintf(&b, pattern+"\n", args...) }
	line("%s", w.Summary)
	count := "设备数待核"
	if w.Scope.Devices > 0 {
		count = fmt.Sprintf("%d 台设备", w.Scope.Devices)
	}
	line("范围  %s  %s  %s  批次 %s", w.Scope.Environment, term.Dash(w.Scope.Region), count, term.Dash(w.Collection))
	if w.Task == "status" && w.Scope.Devices > 0 && (w.Coverage == "complete" || w.Confirmed > 0 || w.Unknown > 0) {
		line("风险  已确认 %d 项  待核 %d 项", w.Confirmed, w.Unknown)
	}
	if w.Task == "impact" || w.Task == "path" {
		line("业务复测  待核，设备证据不能确认应用恢复")
	}
	if w.Verification.Previous != "" {
		line("对照  %s  %s  %s", w.Verification.Previous, workflowText(w.Verification.Comparison), workflowText(w.Verification.ComparisonReason))
	}
	renderWorkflowEvidence(cmd, line, w, q)
	if w.GapCount != 0 && w.RefreshTargets > 0 {
		line("待核  %d 项缺口，%d 台设备有补采建议", w.GapCount, w.RefreshTargets)
	} else if w.GapCount != 0 {
		line("待核  %d 项缺口", w.GapCount)
	}
	for _, gap := range groupGaps(w.Gaps, detail) {
		if gap.Code == "narrower_collection" && gap.Reason != "" {
			line("  最新批次覆盖设备较少，不能据此判断全网。较大范围的历史批次为 %s", gap.Reason)
		} else {
			line("  %s", joinLabels(workflowText(gap.Code), gap.Dimension, gap.Subject))
		}
	}
	if detail {
		for _, ref := range w.Evidence {
			line("  %s  %s  %s  %s", ref.Dimension, ref.ObservedAt, ref.Freshness, ref.ID)
		}
	}
	if w.Guidance != "" {
		line("下一步  %s", w.Guidance)
	}
	if w.Collection == "" && w.Scope.Environment != "" {
		line("查看已有批次  %s", collectionHint(cmd, w.Scope.Environment, w.Scope.Region))
	}
	if w.HistoryCandidate != "" {
		line("历史参考  %s  仅供对照，不替代本次评估", w.HistoryCandidate)
	}
	if cmd != nil && cmd.Name() != "workflow" && w.ContextRef != "" && detail {
		replay := workflowFollowUp(cmd, w.Scope, "fabric.workflow", map[string]any{"context_ref": w.ContextRef})
		line("同批次 JSON  %s --json", replay)
	}
	if w.Task == "impact" && w.ContextRef != "" && (detail || w.RefreshTargets == 0) {
		cmdline := workflowFollowUp(cmd, w.Scope, "fabric.workflow", map[string]any{"context_ref": w.ContextRef})
		line("用最新批次复验  %s --recheck", cmdline)
	}
	renderContinuations(cmd, line, w, detail)
	return term.Printf(out, "%s", b.String())
}

func renderWorkflowEvidence(cmd *cobra.Command, line func(string, ...any), w app.WorkflowResult, q app.WorkflowRequest) {
	for i, o := range w.Candidates {
		line("  %d  %s  %s  VRF %s  VNI %d  VLAN %d", i+1, term.Dash(o.Name), o.Scope.Region, term.Dash(o.Scope.VRF), o.Scope.VNI, o.Scope.VLAN)
		if choice := workflowChoiceCommand(cmd, w, q, o.ID); choice != "" {
			line("    %s", choice)
		} else {
			line("    保留路径另一端，使用 %s", term.ShellCommand([]string{"--collection-id", w.Collection, "--" + w.Choose + "-id", o.ID}))
		}
	}
	if w.MoreCandidates {
		line("候选过多，请先限定区域或转发域")
	}
	for _, row := range w.Rows {
		line("  %s  %s  %s  %s  %s  %s", row.Scope.Region, firstLabel(row.Switch, row.Scope.Device), row.Interface, workflowText(row.Item), workflowText(row.Status), workflowText(row.Reason))
	}
	printFindings(line, w.Findings)
	if w.Review != nil {
		if w.Review.SampledCode != "" {
			line("维护判断  采样时 %s  当前 %s", workflowText(w.Review.SampledCode), workflowText(w.Review.CurrentCode))
		}
		line("检查  %s  共 %d 项  %d 条证据", workflowText(w.Review.Verdict), w.Review.Total, w.Review.EvidenceCount)
		for _, step := range w.Review.Steps {
			if w.Task == "path" {
				line("  %s  %s  %s", step.Reason, step.Item, workflowText(step.Status))
			} else {
				line("  %s  %s  %d  %s", workflowText(step.Item), workflowText(step.Status), step.Count, workflowText(step.Reason))
			}
		}
	}
	if w.AccessTotal > 0 {
		line("影响清单  接入端口 %d–%d，共 %d 个。地址为独立观测，业务归属待核。", w.AccessFirst, w.AccessLast, w.AccessTotal)
	}
	for _, a := range w.Access {
		line("  %s  %s  VLAN %v  %s  %s", a.Port, workflowText(a.Attachment), a.VLANs, strings.Join(a.IPs, ","), strings.Join(a.MACs, ","))
		if a.More {
			line("    该端口还有明细，请继续查看影响清单。")
		}
	}
}

func firstLabel(name, id string) string {
	if name != "" {
		return name
	}
	return id
}

func renderContinuations(cmd *cobra.Command, line func(string, ...any), w app.WorkflowResult, detail bool) {
	for _, a := range w.Actions {
		if a.Operation == "fabric.workflow.refresh.preview" && w.ContextRef != "" {
			line("预览任务补采  %s", workflowFollowUp(cmd, w.Scope, a.Operation, a.Arguments))
		}
		if a.Operation == "fabric.workflow" && (a.Reason == "next_page" || a.Reason == "next_refresh_targets" || a.Reason == "next_access") {
			title := "下一页"
			if a.Reason == "next_access" {
				title = "继续查看影响清单"
			}
			if a.Reason == "next_refresh_targets" {
				title = "其余补采目标"
			}
			line("%s  %s", title, workflowFollowUp(cmd, w.Scope, a.Operation, a.Arguments))
		}
		if a.Operation == "fabric.collect.preview" && (detail || w.ContextRef == "") {
			line("补采预览  %s", workflowCollectPreview(w, a))
		}
	}
	if w.RefreshTargets > 0 && (detail || w.ContextRef == "") {
		line("单机补采只核对缺项。复核原任务时，请先预览任务范围并明确授权，系统会绑定新批次重算。")
	}
}

func workflowCollectPreview(w app.WorkflowResult, a app.NextAction) string {
	raw, _ := a.Arguments["dimension"].([]string)
	if list, ok := a.Arguments["dimension"].([]any); ok {
		for _, v := range list {
			if s, ok := v.(string); ok {
				raw = append(raw, s)
			}
		}
	}
	id, _ := a.Arguments["subject_id"].(string)
	args := []string{"netops", "evidence", a.Operation, "--environment", w.Scope.Environment, "--collection-id", w.Collection, "--subject-id", id}
	for _, dimension := range raw {
		args = append(args, "--dimension", dimension)
	}
	if len(w.Scope.Fields) > 0 {
		args = append(args, "--allow-field", strings.Join(w.Scope.Fields, ","))
	}
	return term.ShellCommand(args)
}

func workflowText(value string) string {
	if label := workflowLabels[value]; label != "" {
		return label
	}
	return value
}

var workflowLabels = map[string]string{
	"neighbor_conflict": "邻居证据冲突",
	"new":               "新增", "worse": "恶化", "improved": "改善", "resolved": "已恢复", "persistent": "持续", "difference": "差异", "info": "提示",
	"missing": "缺失", "unconfirmed": "待核", "unverified_retry_lineage": "无法确认补采与原批次的关系", "matched": "身份匹配", "fresh": "有效期内", "stale": "已过期", "health": "健康检查",
	"not_established": "会话未建立", "not_full": "邻接未达到 Full", "vpc_inconsistent": "vPC 不一致", "nve_down": "NVE 对端不可用", "vni_down": "VNI 不可用",
	"complete": "完整", "partial": "不完整", "failed": "失败", "unsupported": "不支持", "not_requested": "未请求",
	"recheck_scope_changed": "复验范围变化", "no_new_observation": "没有更新的观测",
	"scope_or_clock_mismatch": "范围或时间不一致", "previous_incomplete": "历史缺证，无法证明发生改善", "current_incomplete": "当前缺证", "change_pending": "执行未决，先核对执行回执", "change_invalidated": "变更前证据已失效", "narrower_collection": "本次采集仅覆盖部分设备", "membership_changed": "批次设备成员发生变化", "isolated": "孤立接入", "degraded": "冗余降级", "peer_issues": "对端异常", "no_assessments": "缺少评估记录", "observation_set_incomplete": "采集维度不完整",
	"recomputed": "已按相同范围重算", "incomparable": "两批证据不可比",
	"fail": "异常", "pass": "通过", "ok": "正常", "ready": "具备维护条件", "risky": "有风险", "blocked": "不可维护", "unknown": "待核", "observed": "已观测", "not_observed": "未观测到",
	"conflict": "存在冲突", "local": "本地接入", "remote": "远端学习", "single_homed": "单归", "dual_homed": "双归", "takeover": "接管检查",
	"critical": "严重", "high": "高", "medium": "中", "low": "低", "stale_or_future_evidence": "证据已过期或时间异常",
	"collection_unavailable": "当前范围没有可读取的批次", "projection_unavailable": "本批次没有可用索引", "pinned_intent_required": "该批次未绑定网络意图",
	"ambiguous_object": "存在同名或同地址对象", "object_unconfirmed": "未确认对象", "missing_dimensions": "缺少所需运行数据", "complete_region_required": "缺少全区域证据",
	"incomparable_evidence": "缺少同范围、时间更新的可比证据", "endpoint_coverage_incomplete": "终端观测不完整",
}

// Build a runnable continuation even for short aliases that do not expose
// paging flags. Only replay the known read arguments and original field mask.
func workflowFollowUp(cmd *cobra.Command, scope app.WorkflowScope, operation string, values map[string]any) string {
	argv := []string{"netops", "evidence", operation}
	local := cmd != nil && (values["context_ref"] != nil || values["task"] != nil)
	if local {
		action := "workflow"
		if operation == "fabric.workflow.refresh.preview" {
			action = "workflow-refresh"
		}
		argv = append(strings.Fields(invocationName(cmd)), action)
		for _, k := range []string{"task", "source", "target"} {
			if value, ok := values[k].(string); ok {
				argv = append(argv, value)
			}
		}
		for _, k := range []string{"identity-key-file", "settings"} {
			if f := cmd.Flags().Lookup(k); f != nil && f.Changed {
				argv = append(argv, "--"+k, f.Value.String())
			}
		}
		if no, _ := cmd.Flags().GetBool("no-settings"); no {
			argv = append(argv, "--no-settings")
		}
	}
	argv = append(argv, "--environment", scope.Environment)
	for _, key := range []string{"task", "source", "target", "source_id", "target_id", "region", "vrf", "vlan", "vni", "collection_id", "previous_collection_id", "limit", "context_ref", "access_cursor", "cursor", "refresh_cursor"} {
		if local && (key == "task" || key == "source" || key == "target") {
			continue
		}
		if value, ok := values[key]; ok {
			argv = append(argv, "--"+strings.ReplaceAll(key, "_", "-"), fmt.Sprint(value))
		}
	}
	if len(scope.Fields) > 0 {
		argv = append(argv, "--allow-field", strings.Join(scope.Fields, ","))
	}
	return term.ShellCommand(argv)
}

// Only combine identical causes on the current page. Coverage warnings link
// to a specific historical batch and must stay visible.
func groupGaps(gaps []app.Gap, detail bool) []app.Gap {
	if detail || len(gaps) < 2 {
		return gaps
	}
	counts := map[app.Gap]int{}
	var out []app.Gap
	for _, g := range gaps {
		key := g
		key.Subject = ""
		counts[key]++
		if counts[key] == 1 {
			out = append(out, g)
		}
	}
	for i, g := range out {
		g.Subject = ""
		if n := counts[g]; n > 1 {
			out[i].Subject = fmt.Sprintf("%d 项（--detail 展开）", n)
		}
	}
	return out
}
