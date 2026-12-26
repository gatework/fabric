package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	ncli "github.com/gatework/netops/cli"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/operator"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/check"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/report"
	"github.com/gatework/fabric/internal/review"
)

func jsonRequested(cmd *cobra.Command) bool {
	enabled, _ := cmd.Flags().GetBool("json")
	return enabled
}

func writeJSON(cmd *cobra.Command, v any) error {
	return ncli.WriteCommandResult(cmd, v, nil)
}

func newParse(e env) *cobra.Command {
	var file, show string
	c := &cobra.Command{
		Use:   "parse",
		Short: "解析一份 running-config 或 show 命令输出，输出 JSON",
		RunE: func(cmd *cobra.Command, _ []string) error {
			sw, err := inventory.ParseFile(cmd.Context(), file, show)
			if errors.Is(err, inventory.ErrUnknownCommand) {
				return fmt.Errorf("%w: 不支持的命令 %q", ncli.ErrUsage, show)
			}
			if err != nil {
				return err
			}
			if show == "" {
				return writeJSON(cmd, sw.Config)
			}
			return writeJSON(cmd, sw)
		},
	}
	c.Flags().StringVar(&file, "file", "", "输入文件")
	c.Flags().StringVar(&show, "show", "", "show 命令（省略表示 running-config）")
	_ = c.MarkFlagRequired("file")
	return c
}

func sshFlags(c *cobra.Command, s *bootstrap.SSH) {
	c.Flags().IntVar(&s.Port, "port", 22, "SSH 端口")
	c.Flags().StringVar(&s.KnownHosts, "known-hosts", "", "known_hosts 文件")
	c.Flags().StringVar(&s.HostKeyPolicy, "host-key-policy", "strict", "主机密钥策略：strict、accept-new 或 replace")
	c.Flags().DurationVar(&s.LoginTimeout, "login-timeout", 30*time.Second, "登录超时")
	c.Flags().DurationVar(&s.CommandTimeout, "command-timeout", 120*time.Second, "单条命令超时")
}

func newCollect(e env) *cobra.Command {
	var environment string
	var intentPath, output string
	var hosts []string
	var parallel int
	var registered bool
	var ssh bootstrap.SSH
	c := &cobra.Command{
		Use:   "collect",
		Short: "采集交换机运行配置与运行状态到快照目录",
		RunE: func(cmd *cobra.Command, _ []string) error {
			maxAge, _ := cmd.Flags().GetDuration("max-age")
			if err := ncli.ValidateCollection(true, maxAge); err != nil {
				return err
			}
			env := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
			profile, err := env.ReadEnvironment(cmd.Context(), environment, "")
			if err != nil {
				return err
			}
			sel, err := ncli.DeviceSelector(cmd)
			if err != nil {
				return err
			}
			hostSel, err := nd.ParseSelection(hosts, nil)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			if profile != nil {
				return collectEnvironment(cmd, e, env, *profile, intentPath, sel, hostSel, output, parallel)
			}
			scoped := registered || cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude")
			explicitHosts := hosts
			if scoped && intentPath != "" || registered {
				// With selectors the configured intent bounds the collection.
				explicitHosts = nil
			} else if len(hosts) > 0 && !cmd.Flags().Changed("intent") {
				intentPath = ""
			}
			dryRun, _ := cmd.Flags().GetBool("dry-run")
			if dryRun && intentPath == "" && len(explicitHosts) == 0 {
				return previewCollection(cmd, nil)
			}
			targets, err := collectTargets(intentPath, explicitHosts)
			if err != nil {
				return err
			}
			targets = slices.DeleteFunc(targets, func(d nd.Device) bool { return !sel.Match(d) || scoped && !hostSel.Match(d) })
			if dryRun {
				return previewCollection(cmd, targets)
			}
			if len(targets) == 0 {
				return fmt.Errorf("%w: 没有匹配的交换机", ncli.ErrNoData)
			}
			return collectBatch(cmd, e, targets, output, parallel, lazyCollector(cmd.Context(), e, ssh))
		},
	}
	c.Flags().StringVar(&environment, "environment", "", "设备清单与缓存所属环境")
	c.Flags().StringArray("select", nil, "设备选择器，可重复")
	c.Flags().BoolVar(&registered, "configured-members", false, "仅采集意图中登记的 Fabric 成员")
	c.Flags().StringVar(&intentPath, "intent", "", "意图文件（采集其中全部交换机）")
	c.Flags().StringSliceVar(&hosts, "host", nil, "交换机管理地址，可重复")
	c.Flags().StringVarP(&output, "output", "o", "snapshots", "快照根目录")
	c.Flags().Bool("dry-run", false, "仅显示本次采集的目标")
	c.Flags().Duration("max-age", 0, "仅复用指定时长内完整、同身份的采集证据；0 表示重新采集")
	c.Flags().Bool("quiet", false, "隐藏采集进度")
	c.Flags().IntVarP(&parallel, "parallel", "p", 8, "并发数")
	sshFlags(c, &ssh)
	return c
}

// Load credentials only when a switch requires an actual connection.
func lazyCollector(ctx context.Context, e env, ssh bootstrap.SSH) inventory.Collector {
	open := sync.OnceValues(func() (inventory.Collector, error) {
		creds, err := e.credentials(ctx)
		if err != nil {
			return nil, err
		}
		return ssh.Collector(creds)
	})
	return func(ctx context.Context, d nd.Device) (capture.Capture, error) {
		fetch, err := open()
		if err != nil {
			return capture.Capture{}, err
		}
		return fetch(ctx, d)
	}
}

func authorizeCollection(ctx context.Context, targets []nd.Device) error {
	if allow := operator.DeviceAuthorization(ctx); allow != nil {
		for _, d := range targets {
			if !allow("fabric", d.Clone()) {
				return errors.New("fabric: collection target outside authorized scope")
			}
		}
	}
	return ctx.Err()
}

func previewCollection(cmd *cobra.Command, targets []nd.Device) error {
	if err := authorizeCollection(cmd.Context(), targets); err != nil {
		return err
	}
	if jsonRequested(cmd) {
		if targets == nil {
			targets = []nd.Device{}
		}
		return writeJSON(cmd, map[string]any{"targets": targets})
	}
	for _, d := range targets {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), term.SingleLine(d.Label())); err != nil {
			return err
		}
	}
	return nil
}

func collectBatch(cmd *cobra.Command, e env, targets []nd.Device, output string, workers int, fetch inventory.Collector) error {
	if err := authorizeCollection(cmd.Context(), targets); err != nil {
		return err
	}
	started := time.Now().UTC()
	maxAge, _ := cmd.Flags().GetDuration("max-age")
	reuse, err := collectionReuse(cmd.Context(), e, targets, output, started, maxAge)
	if err != nil {
		return err
	}
	st, err := store.NewBatch(output, started)
	if err != nil {
		return err
	}
	var progress *term.BatchProgress
	var events batch.Events[inventory.CollectResult]
	if quiet, _ := cmd.Flags().GetBool("quiet"); !quiet {
		progress = term.NewBatchProgress(cmd.Context(), e.stderr, e.environ["TERM"] == "dumb")
		progress.Begin("采集快照", len(targets))
		events.Started = func(d nd.Device) { progress.Start(d.Mgmt) }
		events.Finished = func(r batch.Result[inventory.CollectResult]) {
			progress.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded)
		}
	}
	results, err := inventory.Collect(cmd.Context(), targets, st.Root(), workers, events, reuse, fetch)
	if progress != nil {
		progress.Close()
		if writeErr := progress.Err(); writeErr != nil {
			return writeErr
		}
	}
	if err != nil && len(results) == 0 {
		return err
	}
	// Preserve target outcomes even when no device produced a command body.
	persist, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 30*time.Second)
	defer cancel()
	_, saveErr := st.WriteJSON(persist, "collection.json", struct {
		Started  time.Time                 `json:"started_at"`
		Finished time.Time                 `json:"finished_at"`
		Devices  []inventory.CollectResult `json:"devices"`
		Receipts []cache.Receipt           `json:"receipts"`
	}{started, time.Now().UTC(), results, collectionReceipts(results)})
	if saveErr != nil {
		return errors.Join(err, saveErr)
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	if root := layout.DataRoot(); root != "" {
		collection := environment.NewCollection("fabric", started)
		collection.Finished = time.Now().UTC()
		name := e.environmentName
		if name == "" {
			name = layout.EnvironmentName(nil)
		}
		if saveErr := environment.PublishStream(persist, root, name, collection, fabricMembers(persist, collection.ID, st.Root(), results)); saveErr != nil {
			return errors.Join(err, saveErr)
		}
		e.collectionID = collection.ID
	}
	return errors.Join(err, reportCollection(cmd, e, st.Root(), results))
}

func collectionReceipts(results []inventory.CollectResult) []cache.Receipt {
	receipts := make([]cache.Receipt, 0, len(results))
	for _, r := range results {
		receipts = append(receipts, r.Receipt)
	}
	return receipts
}

func reportCollection(cmd *cobra.Command, e env, path string, results []inventory.CollectResult) error {
	machine := jsonRequested(cmd)
	var failed, succeededCommands, rejectedCommands int
	for _, r := range results {
		succeededCommands += r.Succeeded
		rejectedCommands += r.Rejected
		if !machine && len(r.Failures) > 0 {
			fmt.Fprintf(e.stdout, "  %s：%d 条成功，%d 条被拒\n", r.Mgmt, r.Succeeded, r.Rejected)
			for _, f := range r.Failures {
				fmt.Fprintf(e.stdout, "    %s：%s\n", term.SingleLine(f.Command), f.Code)
			}
		}
		if r.Error != "" {
			failed++
			if !machine {
				if _, err := fmt.Fprintf(e.stdout, "  %s 失败：%s（已保存 %d 条命令）\n", r.Mgmt, r.Error, r.Commands); err != nil {
					return err
				}
			}
		}
	}
	if machine {
		if err := writeJSON(cmd, map[string]any{"collection_id": e.collectionID, "path": path, "devices": results, "failed": failed, "receipts": collectionReceipts(results)}); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(e.stdout, "采集完成：%d 台成功，%d 台失败；命令 %d 条成功，%d 条被拒\n快照目录 %s\n", len(results)-failed, failed, succeededCommands, rejectedCommands, path); err != nil {
			return err
		}
	}
	if failed > 0 {
		return exit(ExitIncomplete, "")
	}
	return nil
}

func collectTargets(intentPath string, hosts []string) ([]nd.Device, error) {
	targets := make(map[netip.Addr]nd.Device, len(hosts))
	for _, h := range hosts {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return nil, fmt.Errorf("%w: 管理地址 %q 无效", ncli.ErrUsage, h)
		}
		targets[a] = bootstrap.Switch(a)
	}
	in, err := bootstrap.ReadIntent(intentPath)
	if err != nil {
		return nil, err
	}
	if in != nil {
		for _, r := range in.Regions {
			for _, s := range r.Switches {
				d := bootstrap.Switch(s.Mgmt.Addr)
				d.Name, d.Role, d.Site, d.Model, d.Labels = s.Name, s.Role.String(), r.Name, s.Model, s.Labels
				targets[d.Mgmt] = d
			}
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: 请用 --intent 或 --host 指定交换机", ncli.ErrUsage)
	}
	return slices.SortedFunc(maps.Values(targets), nd.Compare), nil
}

type fleetFlags struct {
	snapshot string
	intent   string
	bits     int
}

func (f *fleetFlags) bind(c *cobra.Command, needIntent bool) {
	f.bindInputs(c)
	_ = c.MarkFlagRequired("snapshot")
	if needIntent {
		_ = c.MarkFlagRequired("intent")
	}
}

func (f *fleetFlags) bindInputs(c *cobra.Command) {
	c.Flags().StringVar(&f.snapshot, "snapshot", "", "设备环境中的快照 ID")
	c.Flags().StringVar(&f.intent, "intent", "", "意图文件")
	c.Flags().IntVar(&f.bits, "subnet-bits", 24, "无意图时按管理地址前缀长度划分区域")
}

// load reads the snapshot; dims limits parsing (nil reads everything).
func (f *fleetFlags) load(cmd *cobra.Command, e env, dims []evidence.Dimension, partial bool) (*inventory.Fleet, error) {
	in, err := bootstrap.ReadIntent(f.intent)
	if err != nil {
		return nil, err
	}
	opt := inventory.LoadOptions{Set: e.sets[f.snapshot], AllowPartial: partial, SubnetBits: f.bits, Dimensions: dims}
	if cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") {
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return nil, err
		}
		opt.Selector = &sel
	}
	return inventory.LoadSnapshot(cmd.Context(), f.snapshot, in, opt)
}

type fleetReadFlags struct {
	fleetFlags
	read ncli.ReadOptions
}

func (f *fleetReadFlags) bindRead(cmd *cobra.Command, needIntent bool) {
	f.bind(cmd, needIntent)
	delete(cmd.Flags().Lookup("snapshot").Annotations, cobra.BashCompOneRequiredFlag)
	f.read.Bind(cmd)
	cmd.MarkFlagsMutuallyExclusive("snapshot", "live")
}

// query renders partial results with their original acquisition failure.
func (f *fleetReadFlags) query(e env, dims []evidence.Dimension, render func(*cobra.Command, []string, *inventory.Fleet) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		if f.snapshot != "" && !f.read.Live {
			fleet, err := f.load(cmd, e, dims, true)
			if err != nil {
				return err
			}
			renderErr := render(cmd, args, fleet)
			if fleet.ReadFailed {
				reportFreshness(e.stderr, fleet.Freshness)
				return errors.Join(exit(ExitIncomplete, "部分设备缺少所需证据"), renderErr)
			}
			return renderErr
		}
		fleet, readErr := environmentFleet(cmd, e, f.fleetFlags, f.read, dims)
		if fleet == nil {
			return readErr
		}
		if !jsonRequested(cmd) {
			reportFreshness(e.stderr, fleet.Freshness)
		}
		if readErr != nil && len(fleet.Switches) == 0 {
			if jsonRequested(cmd) {
				if err := ncli.WriteCommandResult(cmd, nil, fleet.Freshness); err != nil {
					return err
				}
			}
			return readErr
		}
		err := render(cmd, args, fleet)
		if readErr != nil {
			return readErr
		}
		return err
	}
}

// loadPrevious applies the same selection to the fixed comparison snapshot.
func (f *fleetReadFlags) loadPrevious(cmd *cobra.Command, e env, path string) (*inventory.Fleet, error) {
	flags := f.fleetFlags
	flags.snapshot = path
	return flags.load(cmd, e, nil, false)
}

func newCheck(e env) *cobra.Command { return checkCommand(e, false) }

func checkCommand(e env, fixed bool) *cobra.Command {
	var ff fleetReadFlags
	var basePath, prevPath, policyPath, region, only, minSeverity string
	var threshold assess.Severity
	var verbose, asJSON bool
	c := &cobra.Command{
		Use:   "check",
		Short: "检查配置关系、运行状态、一致性，以及与意图/基线的偏差",
		RunE: ff.query(e, nil, func(cmd *cobra.Command, _ []string, fleet *inventory.Fleet) error {
			var err error
			req := assure.CheckRequest{Fleet: fleet, Region: region}
			if req.Baseline, err = bootstrap.ReadBaseline(basePath); err != nil {
				return err
			}
			if req.Policy, err = bootstrap.ReadPolicy(policyPath); err != nil {
				return err
			}
			if prevPath != "" {
				if req.Previous, err = ff.loadPrevious(cmd, e, prevPath); err != nil {
					return err
				}
			}
			if only != "" && region == "" {
				if sw, err := fleet.Switch(only); err == nil {
					req.Region = sw.Region
				}
			}
			rep, err := assure.Check(cmd.Context(), req)
			if err != nil {
				return err
			}
			if rep, err = filterCheck(rep, fleet, only, ""); err != nil {
				return err
			}
			return renderCheck(cmd, e, fleet, rep, minSeverity, threshold, asJSON, verbose)
		}),
	}
	if fixed {
		ff.bind(c, false)
	} else {
		ff.bindRead(c, false)
	}
	c.Flags().StringVar(&basePath, "baseline", "", "基线文件")
	c.Flags().StringVar(&prevPath, "previous", "", "上一次采集的快照目录，用于发现运行状态退化")
	c.Flags().StringVar(&policyPath, "policy", "", "规则策略文件（启用/停用、级别、参数）")
	c.Flags().StringVar(&region, "region", "", "只检查一个区域")
	c.Flags().StringVar(&only, "switch", "", "只看与一台交换机有关的发现")
	c.Flags().TextVar(&threshold, "fail-on", assess.SeverityInfo, "发现达到此级别时返回 3，保留较低级别的报告")
	c.Flags().StringVar(&minSeverity, "severity", "", "只看不低于该级别的发现：critical、high、medium、low、info")
	c.Flags().BoolVarP(&verbose, "verbose", "v", false, "列出全部发现")
	completeSwitches(e, c, "switch")
	completeRegions(e, c, "region")
	_ = c.RegisterFlagCompletionFunc("severity", cobra.FixedCompletions([]cobra.Completion{"critical", "high", "medium", "low", "info"}, cobra.ShellCompDirectiveNoFileComp))
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	return c
}

func renderCheck(cmd *cobra.Command, e env, fleet *inventory.Fleet, rep check.Report, minSeverity string, threshold assess.Severity, asJSON, verbose bool) error {
	view := rep
	var err error
	if minSeverity != "" {
		view, err = filterCheck(rep, fleet, "", minSeverity)
	}
	if err != nil {
		return err
	}
	if asJSON {
		err = ncli.WriteCommandResult(cmd, view, fleet.Freshness)
	} else {
		err = report.Check(e.stdout, view, report.CheckOptions{Verbose: verbose})
	}
	if err != nil {
		return err
	}
	if cmd.Flags().Changed("fail-on") {
		return checkExit(rep, threshold)
	}
	return checkExit(view, threshold)
}

func checkExit(rep check.Report, threshold assess.Severity) error {
	switch {
	case rep.Incomplete():
		return exit(ExitIncomplete, "")
	case slices.ContainsFunc(rep.Findings(), func(f assess.Finding) bool { return f.Severity >= threshold }):
		return exit(ExitFindings, "")
	default:
		return nil
	}
}

func newBackup(e env) *cobra.Command {
	c := checkCommand(e, true)
	c.Use = "backup"
	c.Short = "检查备份配置，默认读取 fabric.yml 的 backup_snapshot"
	c.Args = cobra.NoArgs
	return c
}

func writeOutput(cmd *cobra.Command, path string, body []byte) error {
	return writeOutputReceipt(cmd, path, body, nil)
}

func writeOutputReceipt(cmd *cobra.Command, path string, body []byte, detail map[string]any) error {
	if path == "" || path == "-" {
		if jsonRequested(cmd) {
			return exit(ExitError, "请用 --output FILE 保存原生文件，stdout 将返回 JSON 回执")
		}
		_, err := cmd.OutOrStdout().Write(body)
		return err
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return exit(ExitIncomplete, "导出目标须为普通文件")
	} else if err != nil && !os.IsNotExist(err) {
		return exit(ExitIncomplete, "%s", err)
	}
	if _, err := disk.WriteFile(cmd.Context(), path, body); err != nil {
		return exit(ExitIncomplete, "%s", err)
	}
	if jsonRequested(cmd) {
		receipt := map[string]any{"path": path, "bytes": len(body)}
		maps.Copy(receipt, detail)
		return writeJSON(cmd, receipt)
	}
	return nil
}

func newBaseline(e env) *cobra.Command {
	c := &cobra.Command{Use: "baseline", Short: "基线管理"}
	var ff fleetFlags
	var output string
	derive := &cobra.Command{
		Use:   "derive",
		Short: "按现网多数值生成基线草稿",
		RunE: func(cmd *cobra.Command, _ []string) error {
			fleet, err := ff.load(cmd, e, inventory.ConfigOnly(), false)
			if err != nil {
				return err
			}
			body, err := baseline.Encode(assure.DeriveBaseline(fleet))
			if err != nil {
				return err
			}
			return writeOutput(cmd, output, body)
		},
	}
	ff.bind(derive, false)
	derive.Flags().StringVarP(&output, "output", "o", "-", "输出文件")
	c.AddCommand(derive)
	return c
}

func newAdopt(e env) *cobra.Command {
	var ff fleetFlags
	var output string
	c := &cobra.Command{
		Use:   "adopt",
		Short: "从现网反推意图草稿（存量 fabric 纳管）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ff.intent = ""
			fleet, err := ff.load(cmd, e, inventory.ConfigOnly(), false)
			if err != nil {
				return err
			}
			in, conflicts := assure.Adopt(fleet)
			body, err := fabric.EncodeIntent(in)
			if err != nil {
				return err
			}
			validation := in.Validate()
			detail := map[string]any{"conflicts": conflicts, "valid": validation == nil}
			if validation != nil {
				detail["validation_error"] = validation.Error()
			}
			if err := writeOutputReceipt(cmd, output, body, detail); err != nil {
				return err
			}
			out := e.stdout
			if jsonRequested(cmd) || output == "" || output == "-" {
				out = e.stderr
			}
			if err := report.Conflicts(out, conflicts); err != nil {
				return err
			}
			if validation != nil {
				return exit(ExitFindings, "草稿未通过校验，请先修正：%v", validation)
			}
			return nil
		},
	}
	ff.bind(c, false)
	c.Flags().StringVarP(&output, "output", "o", "-", "意图草稿输出文件")
	return c
}

func (f *changeOptions) plan(cmd *cobra.Command, e env) error {
	fleet, err := f.fleet.load(cmd, e, inventory.AssignmentDimensions(), false)
	if err != nil {
		return err
	}
	base, err := bootstrap.ReadBaseline(f.baseline)
	if err != nil {
		return err
	}
	now := time.Now()
	rec, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	b, err := review.PlanContext(cmd.Context(), review.PlanRequest{
		Fleet: fleet, Snapshot: snapshotDigest(f.fleet.snapshot), Baseline: base, Region: f.region, Switches: f.switches,
		Prune: f.prune, Save: f.save, Strategy: f.strategy, Now: now, Change: rec,
	})
	if err != nil {
		return err
	}
	machine := jsonRequested(cmd)
	outcome := planOutcome(b)
	if !machine {
		printBundle(e, b)
	}
	if outcome != nil || len(b.Items) == 0 {
		if machine {
			if err := writeChange(cmd, "plan", map[string]any{"plan": reviewBundle(b), "path": ""}); err != nil {
				return err
			}
		}
		return outcome
	}
	st, err := store.Open(filepath.Join(f.plans, b.ID))
	if err != nil {
		return err
	}
	if err := review.WriteBundle(cmd.Context(), st, b); err != nil {
		return err
	}
	if err := e.indexChange(cmd.Context(), b.ID, "", ""); err != nil {
		return err
	}
	if machine {
		return writeChange(cmd, "plan", map[string]any{"plan": reviewBundle(b), "path": st.Root()})
	}
	_, _ = fmt.Fprintf(e.stdout, "\n计划 %s 已写入 %s\n下发：fabric change --apply %s --confirm %s\n", b.ID, st.Root(), b.ID, b.ID)
	return nil
}

func planOutcome(b *review.Bundle) error {
	if b != nil && len(b.Refused) > 0 {
		return exit(ExitIncomplete, "%d 台交换机拒绝规划", len(b.Refused))
	}
	return nil
}

// snapshotDigest extracts the verified set ID from its resolved runtime or configuration directory.
func snapshotDigest(dir string) evidence.Digest {
	id := evidence.Digest(filepath.Base(filepath.Dir(dir)))
	if id.Valid() {
		return id
	}
	return ""
}

// reviewBundle includes the vendor commands, inverses and dependencies for JSON review.
func reviewBundle(b *review.Bundle) any {
	type reviewed struct {
		*review.Bundle
		Steps []change.Envelope `json:"steps"`
	}
	r := reviewed{Bundle: b}
	for _, it := range b.Items {
		e, _ := it.Plan.Envelope()
		r.Steps = append(r.Steps, e)
	}
	return r
}

func printBundle(e env, b *review.Bundle) {
	w := e.stdout
	_, _ = fmt.Fprintf(w, "规划结果：%d 台需要变更，%d 台已符合，%d 台拒绝\n", len(b.Items), b.Unchanged, len(b.Refused))
	if len(b.Items) > 0 {
		_, _ = fmt.Fprintf(w, "计划 %s，保存启动配置 %t\n", b.ID, b.Save)
		printGovernance(e, b)
	}
	for _, r := range b.Refused {
		_, _ = fmt.Fprintf(w, "  拒绝 %s：%s\n", r.Switch, r.Reason)
	}
	for _, wave := range b.Waves {
		_, _ = fmt.Fprintf(w, "\n第 %d 批（%s）\n", wave.Index, wave.Label)
		for _, m := range wave.Switches {
			it, _ := b.Item(m.Name)
			var parts []string
			for k, n := range it.Summary {
				parts = append(parts, fmt.Sprintf("%s×%d", k, n))
			}
			_, _ = fmt.Fprintf(w, "  %s [%s] %d 条命令：%s%s\n", m.Name, m.Role, len(it.Plan.Commands()), strings.Join(slices.Sorted(slices.Values(parts)), "，"), impactText(it))
		}
	}
}

// filterCheck keeps the findings about one switch and at or above a
// severity. Rule outcomes stay, so coverage is still reported.
func filterCheck(rep check.Report, fleet *inventory.Fleet, only, minSeverity string) (check.Report, error) {
	floor := assess.SeverityUnset
	if minSeverity != "" {
		s, err := assess.ParseSeverity(minSeverity)
		if err != nil {
			return rep, exit(ExitError, "--severity %q 无效，可选 critical、high、medium、low、info", minSeverity)
		}
		floor = s
	}
	key := ""
	if only != "" {
		sw, err := fleet.Switch(only)
		if err != nil {
			return rep, exit(ExitError, "%v（可用 Tab 补全交换机名）", err)
		}
		key = sw.Key()
	}
	if floor == assess.SeverityUnset && only == "" {
		return rep, nil
	}
	keep := func(name string, a assess.Assessment, switchLevel bool) assess.Assessment {
		var fs []assess.Finding
		for _, f := range a.Findings {
			if f.Severity < floor {
				continue
			}
			if only != "" && !(switchLevel && name == key) && !assure.Names(f.Subject, only) {
				continue
			}
			fs = append(fs, f)
		}
		a.Findings = fs
		a.Counts = map[assess.Severity]int{}
		for _, f := range fs {
			a.Counts[f.Severity]++
		}
		return a
	}
	out := check.Report{Fabrics: map[string]assess.Assessment{}, Switches: map[string]assess.Assessment{}}
	for name, a := range rep.Fabrics {
		out.Fabrics[name] = keep(name, a, false)
	}
	for name, a := range rep.Switches {
		if only != "" && name != key {
			continue
		}
		out.Switches[name] = keep(name, a, true)
	}
	return out, nil
}
