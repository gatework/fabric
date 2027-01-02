package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/event"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/runs"
	"github.com/gatework/netops/v2/term"
)

func riskStore(c *cobra.Command, e env) (string, string, error) {
	layout := bootstrap.Env{App: "fabric", Home: e.home, Environ: e.environ}
	explicit, _ := c.Flags().GetString("environment")
	name, _, _, err := layout.ApplicationEnvironment(c.Context(), explicit)
	if err != nil {
		return "", "", err
	}
	path, err := environment.Path(layout.DatabaseTarget(name), name)
	return name, path, err
}

func newRisk(e env) *cobra.Command {
	root := &cobra.Command{Use: "risk", Short: "从固定批次扫描、归档、查询和对比风险"}
	root.AddCommand(scanCommand(e, false), scanCommand(e, true))
	for _, action := range []string{"list", "evaluate", "compare", "explain", "recheck"} {
		root.AddCommand(insightCommand(e, action, "risk."+action))
	}
	return root
}

func newEvidence(e env) *cobra.Command {
	root := &cobra.Command{Use: "evidence", Short: "查询固定批次的对象、事实、关系与证据"}
	root.AddCommand(newCollections(e))
	for _, route := range app.InsightRoutes() {
		if !strings.HasPrefix(route.Action, "risk.") {
			root.AddCommand(insightCommand(e, strings.TrimPrefix(route.Action, "evidence."), route.Action))
		}
	}
	return root
}

func insightMetadata(name, action string) *cobra.Command {
	c := &cobra.Command{Use: name, Short: insightHelp(action), Args: cobra.NoArgs}
	switch action {
	case "route.receipts":
		c.Long = "离线检索已有的 IPv4 路由点查回执，可按 VRF 和区域过滤。须显式授权 --allow-field ip 并配置身份密钥。回执只证明 IP RIB 观测。"
		c.Example = "  fabric evidence route.receipts --ip 192.0.2.8 --vrf default --allow-field ip --json"
	case "route.lookup":
		c.Long = "先用 fabric evidence route.receipts 检索同一地址和 VRF 的点查回执。使用其 collection_id 查询，须显式授权 --allow-field ip，结果不能证明硬件转发。"
		c.Example = "  fabric evidence route.lookup --collection-id ID --ip 192.0.2.8 --vrf default --allow-field ip --json"
	case "risk.list":
		c.Long = "按固定采集批次查询风险与缺证，不启动扫描。需要 --collection-id。使用 fabric evidence collections 查询可选批次。"
		c.Example = "  fabric risk list --collection-id BATCH --limit 10 --json"
	case "risk.recheck":
		c.Long = "按评估 ID、规则和对象离线复核一条风险，仅读取已归档证据，不连接设备、不核销。只有 risk scan 写入结论。"
		c.Example = "  fabric risk recheck --before OLD_EVAL --after NEW_EVAL --rule-id RULE --subject-id SUBJECT"
	}
	ncli.SetCommandScope(c, "offline_read", "environment")
	ncli.SetResultSchema(c, fmt.Sprintf("fabric.%s.v%d", action, app.InsightVersion(action)))
	return c
}

func insightCommand(e env, name, action string) *cobra.Command {
	var q app.InsightRequest
	var key string
	var fields []string
	c := insightMetadata(name, action)
	f := c.Flags()
	f.StringVar(&key, "identity-key-file", "", "独立的私有身份密钥文件")
	f.StringSliceVar(&fields, "allow-field", nil, "允许指定明文字段 ip、mac、hostname 或 interface_description")
	f.Bool("detail", false, "展开本页证据引用和缺项")
	bindInsightFlags(c, action, &q)
	c.RunE = func(c *cobra.Command, _ []string) error {
		name, path, err := riskStore(c, e)
		if err != nil {
			return err
		}
		q.Environment = name
		layout := bootstrap.Env{App: "fabric", Home: e.home, Environ: e.environ}
		if err := q.BindRoutePolicy(c.Context(), layout, action); err != nil {
			return err
		}
		grants := map[string]bool{}
		for _, field := range fields {
			if !op.IsIdentityField(field) {
				return ncli.ErrUsage
			}
			grants[field] = true
		}
		if (action == "route.receipts" || action == "route.lookup") && !grants["ip"] {
			return fmt.Errorf("fabric: 路由证据须显式授权 --allow-field ip: %w", op.ErrDenied)
		}
		if key == "" {
			key = identityFile(e, path)
		}
		caller, err := app.LocalCaller(name, key, grants)
		if err != nil {
			return fmt.Errorf("fabric: 请用 --identity-key-file 指定已有的身份密钥，或配置 GATEWORK_IDENTITY_KEY_FILE: %w", err)
		}
		ctx := app.WithRiskLogger(c.Context(), ncli.OperationLogger(c.Context()))
		page, err := app.ReadInsight(op.WithCaller(ctx, caller), path, action, q)
		if errors.Is(err, op.ErrArguments) {
			return ncli.ErrUsage
		}
		if err != nil {
			return err
		}
		if jsonRequested(c) || e.linked {
			_, request := e.delivery.Output.Correlation()
			if err := term.WriteOutcome(c.OutOrStdout(), page.Document("fabric."+action, request)); err != nil {
				return err
			}
		} else {
			e.delivery.Output.ReportStatus(page.Status())
			printInsight(c, page)
		}
		if code := term.ExitStatus(page.Status()); code != term.ExitOK {
			return exit(code, "")
		}
		return nil
	}
	return c
}

func bindInsightFlags(c *cobra.Command, action string, q *app.InsightRequest) {
	f := c.Flags()
	schema := app.InsightInput(action, true)
	fields, _ := schema["properties"].(map[string]any)
	options := map[string]struct {
		dest *string
		help string
	}{
		"after":                  {&q.After, "变更后评估 ID"},
		"attribute":              {&q.Attribute, "基线或事实属性"},
		"before":                 {&q.Before, "变更前评估 ID"},
		"change":                 {&q.Change, "svi_gateway_add 或 vlan_vni_add"},
		"collection_id":          {&q.Collection, "固定采集批次 ID"},
		"cursor":                 {&q.Cursor, "上一页返回的继续标识"},
		"evaluation_id":          {&q.Evaluation, "指定冻结评估"},
		"evidence_id":            {&q.Evidence, "证据引用"},
		"ip":                     {&q.IP, "授权查询的 IP"},
		"kind":                   {&q.Kind, "对象种类"},
		"mac":                    {&q.MAC, "授权查询的 MAC"},
		"name":                   {&q.Name, "授权查询的主机名"},
		"predicate":              {&q.Predicate, "关系种类"},
		"previous_collection_id": {&q.Previous, "指定前次采集批次"},
		"region":                 {&q.Region, "区域"},
		"rule_id":                {&q.Rule, "规则 ID"},
		"scenario":               {&q.Scenario, "endpoint、segment、overlay、connectivity、vpc 或 maintenance"},
		"severity":               {&q.Severity, "风险级别"},
		"source_id":              {&q.Source, "源对象 ID"},
		"subject_id":             {&q.Subject, "已授权设备或对象 ID"},
		"target_id":              {&q.Target, "目标对象 ID"},
		"vrf":                    {&q.VRF, "VRF"},
	}
	for field := range fields {
		switch field {
		case "fields":
			f.StringSliceVar(&q.Fields, "fields", nil, "指定多个事实属性")
		case "layer":
			f.StringVar(&q.Layer, "layer", "", "网络层次")
			ncli.SetChoices(f.Lookup("layer"), "underlay", "overlay")
		case "protocol":
			f.StringVar(&q.Protocol, "protocol", "", "邻接协议，bgp 仅指 BGP EVPN")
			ncli.SetChoices(f.Lookup("protocol"), "lldp", "cdp", "ospf", "bgp", "nve", "vpc")
		case "issues":
			f.BoolVar(&q.Issues, "issues", false, "明细仅显示异常、差异与缺证，保留总览")
		case "failures_only":
			f.BoolVar(&q.FailuresOnly, "failures-only", false, "明细仅显示已确认异常，保留总览")
		case "vlan":
			f.IntVar(&q.VLAN, "vlan", 0, "VLAN")
		case "vni":
			f.IntVar(&q.VNI, "vni", 0, "VNI")
		case "limit":
			f.IntVar(&q.Limit, "limit", 20, "每页条数，最多 100")
		default:
			option := options[field]
			f.StringVar(option.dest, strings.ReplaceAll(field, "_", "-"), "", option.help)
		}
	}
	required, _ := schema["required"].([]string)
	for _, field := range required {
		_ = c.MarkFlagRequired(strings.ReplaceAll(field, "_", "-"))
	}
	if action == "peers.inspect" || action == "gateway.inspect" {
		c.MarkFlagsMutuallyExclusive("issues", "failures-only")
	}
	if action == "endpoint.lookup" {
		c.MarkFlagsOneRequired("ip", "mac")
		c.MarkFlagsMutuallyExclusive("ip", "mac")
	}
	if action == "object.resolve" {
		c.MarkFlagsMutuallyExclusive("ip", "mac", "name")
	}
	if action == "fact.list" {
		c.MarkFlagsMutuallyExclusive("attribute", "fields")
	}
	if action == "diagnose" {
		c.MarkFlagsMutuallyExclusive("scenario", "rule-id")
	}
}

func identityFile(e env, path string) string {
	if key := e.environ["GATEWORK_IDENTITY_KEY_FILE"]; key != "" {
		return key
	}
	return path + ".identity-key"
}

func prepareKey(ctx context.Context, e env, path string) error {
	if e.environ["GATEWORK_IDENTITY_KEY_FILE"] != "" {
		_, err := op.LoadIdentityKey(identityFile(e, path))
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	key := identityFile(e, path)
	lock, err := disk.Lock(ctx, key+".lock", time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(key); errors.Is(err, os.ErrNotExist) {
		body := make([]byte, 32)
		rand.Read(body)
		_, err = disk.WriteFile(ctx, key, body)
		return err
	}
	_, err = op.LoadIdentityKey(key)
	return err
}

func scanCommand(e env, scheduled bool) *cobra.Command {
	var id, schedule string
	var once, full, rebuild bool
	c := &cobra.Command{Use: "scan", Short: "归档固定批次的风险，不连接设备"}
	f := c.Flags()
	if scheduled {
		c.Use = "schedule"
		c.Short = "按 UTC 轮询已采集的证据，按时间顺序处理未扫描批次"
		f.StringVar(&schedule, "schedule", "*/15 * * * *", "UTC 五段 cron 表达式")
		f.BoolVar(&once, "once", false, "只处理一次后退出")
	} else {
		f.StringVar(&id, "collection-id", "", "固定采集批次 ID")
		f.BoolVar(&rebuild, "rebuild-index", false, "从该批次固定证据重建派生风险索引，保留历史判定")
		_ = c.MarkFlagRequired("collection-id")
	}
	f.BoolVar(&full, "verify-history", false, "全量核验所有原始历史证明")
	c.RunE = func(c *cobra.Command, _ []string) error {
		if e.linked {
			return op.ErrDenied
		}
		if scheduled && !once && jsonRequested(c) {
			return fmt.Errorf("%w: 周期任务只在 --once 时支持 --json", ncli.ErrUsage)
		}
		name, path, err := riskStore(c, e)
		if err != nil {
			return err
		}
		if !scheduled && id == "" {
			return ncli.ErrUsage
		}
		var spec job.Spec
		if scheduled {
			spec, err = job.ParseSpec(schedule, time.UTC)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
		}
		if err := prepareKey(c.Context(), e, path); err != nil {
			return err
		}
		if !scheduled || once {
			return scanOnce(c, path, name, id, full, rebuild)
		}
		layout := bootstrap.Env{App: "fabric", Home: e.home, Environ: e.environ}
		dir := path + ".risk-jobs"
		if layout.Managed() {
			dir = layout.Paths(name).Jobs()
		}
		return scheduleRisk(c, path, name, dir, spec, full)
	}
	return c
}

func scanOnce(c *cobra.Command, path, name, id string, full, rebuild bool) error {
	run := app.ScanRisk
	if rebuild {
		run = app.RebuildRisk
	}
	ctx := app.WithRiskLogger(c.Context(), ncli.OperationLogger(c.Context()))
	scan, err := run(ctx, path, name, id, full)
	if err != nil {
		return err
	}
	if jsonRequested(c) {
		if err := writeJSON(c, scan); err != nil {
			return err
		}
	} else {
		w := c.OutOrStdout()
		_ = term.Printf(w, "风险扫描  异常 %d  待核 %d  缺证 %d  过期 %d\n恢复 %d  复发 %d  延后 %d 批\n", scan.Failures, scan.Unknown, scan.Gaps, scan.StaleEvidence, scan.Recovered, scan.Reopened, scan.Deferred)
		if scan.Collection != "" {
			_ = term.Printf(w, "采集  %s\n", scan.Collection)
		}
		if scan.Evaluation != "" {
			label := "新评估"
			if scan.Reused {
				label = "复用评估"
			}
			_ = term.Printf(w, "%s  %s\n", label, scan.Evaluation)
		}
		if scan.NextRetry != "" {
			_ = term.Printf(w, "下次重试  %s\n", scan.NextRetry)
		}
	}
	if id == "" && scan.Deferred > 0 {
		return exit(ExitIncomplete, "")
	}
	return nil
}

func scheduleRisk(c *cobra.Command, path, name, dir string, spec job.Spec, full bool) error {
	history, err := runs.OpenDir(dir, runs.DefaultKeep)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(c.ErrOrStderr(), nil))
	events, err := event.NewBus(event.Route{Name: "risk", Sink: event.SinkFunc(func(ctx context.Context, items []event.Event) error {
		for _, e := range items {
			logger.WarnContext(ctx, "risk schedule event", slog.String("kind", string(e.Kind)), slog.String("operation", "fabric.risk.scan"))
		}
		return nil
	})})
	if err != nil {
		return err
	}
	task := scheduledRisk(path, name, spec, full)
	scheduler, err := job.NewScheduler([]job.Job{task}, job.Options{History: history, Events: events, Logger: logger, Source: "fabric"})
	if err != nil {
		return err
	}
	return scheduler.Run(app.WithRiskLogger(c.Context(), ncli.OperationLogger(c.Context())))
}

func scheduledRisk(path, name string, spec job.Spec, full bool) job.Job {
	var checked time.Time
	return job.Job{Name: "fabric.risk.scan", Spec: spec, Run: func(ctx context.Context) (string, error) {
		n, deferred := 0, 0
		for n < 100 {
			scan, err := app.ScanRisk(ctx, path, name, "", false)
			if err != nil {
				return fmt.Sprintf("archived=%d", n), err
			}
			deferred = scan.Deferred
			if scan.Reused {
				break
			}
			n++
		}
		summary := fmt.Sprintf("archived=%d deferred=%d", n, deferred)
		// Reconcile on startup and daily. A failed reconciliation is visible
		// in job history without starving the next batch on every tick.
		if full || time.Since(checked) >= 24*time.Hour {
			if err := environment.VerifyHistory(ctx, path, name); err != nil {
				return summary, err
			}
			checked = time.Now()
		}
		if deferred > 0 {
			return summary, failure.New(failure.CodeIncomplete, "risk scan")
		}
		return summary, nil
	}}
}

func insightHelp(action string) string {
	for _, route := range app.InsightRoutes() {
		if action == route.Action {
			return route.Description
		}
	}
	return "离线查询 fabric." + action
}
