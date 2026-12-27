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
	for _, action := range []string{"list", "evaluate", "compare"} {
		root.AddCommand(insightCommand(e, action, "risk."+action))
	}
	return root
}

func newEvidence(e env) *cobra.Command {
	root := &cobra.Command{Use: "evidence", Short: "查询固定批次的对象、事实、关系与证据"}
	for _, action := range []string{"object.resolve", "fact.list", "relation.list", "evidence.explain", "endpoint.attachments", "segment.inspect", "vpc.inspect", "evpn.route", "nve.peer", "diagnose", "change.preview"} {
		root.AddCommand(insightCommand(e, strings.TrimPrefix(action, "evidence."), action))
	}
	return root
}

func insightCommand(e env, name, action string) *cobra.Command {
	var q app.InsightRequest
	var key string
	var fields []string
	c := &cobra.Command{Use: name, Short: "离线查询 fabric." + action}
	ncli.SetResultSchema(c, "fabric."+action+".v1")
	f := c.Flags()
	f.StringVar(&key, "identity-key-file", "", "独立的私有身份密钥文件")
	f.StringSliceVar(&fields, "allow-field", nil, "允许指定明文字段 ip、mac、hostname 或 interface_description")
	bindInsightFlags(c, action, &q)
	c.RunE = func(c *cobra.Command, _ []string) error {
		name, path, err := riskStore(c, e)
		if err != nil {
			return err
		}
		q.Environment = name
		grants := map[string]bool{}
		for _, field := range fields {
			if !op.IsIdentityField(field) {
				return ncli.ErrUsage
			}
			grants[field] = true
		}
		if key == "" {
			key = identityFile(e, path)
		}
		caller, err := app.LocalCaller(name, key, grants)
		if err != nil {
			return fmt.Errorf("fabric: 请指定 --identity-key-file 或先执行 risk scan: %w", err)
		}
		ctx := app.WithRiskLogger(c.Context(), ncli.OperationLogger(c.Context()))
		page, err := app.ReadInsight(op.WithCaller(ctx, caller), path, action, q)
		if errors.Is(err, op.ErrArguments) {
			return ncli.ErrUsage
		}
		if err != nil {
			return err
		}
		_, request := e.delivery.Output.Correlation()
		if err := term.WriteOutcome(c.OutOrStdout(), page.Document("fabric."+action, request)); err != nil {
			return err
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
	if action == "risk.compare" {
		f.StringVar(&q.Before, "before", "", "变更前评估 ID")
		f.StringVar(&q.After, "after", "", "变更后评估 ID")
		_ = c.MarkFlagRequired("before")
		_ = c.MarkFlagRequired("after")
	} else {
		f.StringVar(&q.Collection, "collection-id", "", "固定采集批次 ID")
		_ = c.MarkFlagRequired("collection-id")
	}
	if action != "evidence.explain" && action != "change.preview" {
		f.StringVar(&q.Region, "region", "", "区域")
		f.StringVar(&q.VRF, "vrf", "", "VRF")
		f.IntVar(&q.VLAN, "vlan", 0, "VLAN")
		f.IntVar(&q.VNI, "vni", 0, "VNI")
		f.StringVar(&q.Subject, "subject-id", "", "已授权设备或对象 ID")
		f.StringVar(&q.Cursor, "cursor", "", "上一页返回的继续标识")
		f.IntVar(&q.Limit, "limit", 20, "每页条数，最多 100")
	}
	switch action {
	case "risk.list", "risk.evaluate", "diagnose":
		if action == "diagnose" {
			f.StringVar(&q.Scenario, "scenario", "", "endpoint、segment、overlay、connectivity、vpc 或 maintenance")
		}
		f.StringVar(&q.Rule, "rule-id", "", "规则 ID")
		f.StringVar(&q.Severity, "severity", "", "风险级别")
		f.StringVar(&q.Evaluation, "evaluation-id", "", "指定冻结评估")
	case "object.resolve":
		f.StringVar(&q.IP, "ip", "", "授权查询的 IP")
		f.StringVar(&q.MAC, "mac", "", "授权查询的 MAC")
		f.StringVar(&q.Name, "name", "", "授权查询的主机名")
		f.StringVar(&q.Kind, "kind", "", "对象种类")
	case "fact.list":
		f.StringSliceVar(&q.Fields, "fields", nil, "指定多个事实属性")
		f.StringVar(&q.Attribute, "attribute", "", "事实属性")
	case "relation.list":
		f.StringVar(&q.Predicate, "predicate", "", "关系种类")
	case "evidence.explain":
		f.StringVar(&q.Evidence, "evidence-id", "", "证据引用")
		_ = c.MarkFlagRequired("evidence-id")
	case "change.preview":
		f.IntVar(&q.VNI, "vni", 0, "VNI")
		f.StringVar(&q.Source, "source-id", "", "参考设备 ID")
		f.StringVar(&q.Target, "target-id", "", "目标设备 ID")
		f.StringVar(&q.Change, "change", "", "svi_gateway_add 或 vlan_vni_add")
		for _, name := range []string{"vni", "source-id", "target-id", "change"} {
			_ = c.MarkFlagRequired(name)
		}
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
	if err := writeJSON(c, scan); err != nil {
		return err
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
