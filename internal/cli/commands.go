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

	"github.com/gatework/net-connector/profiles"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/batch"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/change"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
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
		Short: "解析配置或运行状态，使用 --json 查看完整数据",
		RunE: func(cmd *cobra.Command, _ []string) error {
			sw, err := inventory.ParseFile(cmd.Context(), file, show)
			if errors.Is(err, inventory.ErrUnknownCommand) {
				return fmt.Errorf("%w: 不支持的命令 %q", ncli.ErrUsage, show)
			}
			if err != nil {
				return err
			}
			if !jsonRequested(cmd) {
				if show == "" {
					cfg := sw.Config
					return term.Printf(cmd.OutOrStdout(), "设备 %s  ·  接口 %d  VLAN %d  VRF %d\n", term.Dash(term.SingleLine(cfg.Hostname)), len(cfg.Interfaces), len(cfg.VLANs), len(cfg.VRFs))
				}
				return printParseSummary(cmd, sw)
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

func (e env) prepareCollection(cmd *cobra.Command, layout nboot.Env, environment string, workers int) (*nboot.Environment, *nboot.ResolvedCollection, error) {
	if err := bootstrap.ValidateParallel(workers); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ncli.ErrUsage, err)
	}
	ctx := cmd.Context()
	profile, _ := ctx.Value(collectionProfileKey{}).(*nboot.Environment)
	if profile == nil {
		var err error
		profile, err = layout.ReadEnvironment(ctx, environment, "")
		if err != nil {
			return nil, nil, err
		}
	}
	var concurrency *nboot.ResolvedCollection
	if profile != nil && profile.Paths.Dir != "" {
		explicit := 0
		if cmd.Flags().Changed("parallel") {
			explicit = workers
		}
		policy, err := profile.ResolveCollection("fabric", explicit)
		if err != nil {
			return nil, nil, err
		}
		policy.Limit(operator.LimitParallel(ctx, policy.Parallel, policy.ModuleParallel), "caller")
		concurrency = &policy
		workers = policy.Parallel
	}
	if e.foregroundCollection {
		limited, err := bootstrap.LocalCollection(ctx, workers)
		if err != nil {
			return nil, nil, err
		}
		cmd.SetContext(limited)
	}
	return profile, concurrency, nil
}

func resolvePlan(cmd *cobra.Command, concurrency *nboot.ResolvedCollection, hosts []string, registered bool, intentPath string) (collectionPlan, error) {
	maxAge, _ := cmd.Flags().GetDuration("max-age")
	if err := ncli.ValidateCollection(true, maxAge); err != nil {
		return collectionPlan{}, err
	}
	if err := validateScope(cmd, hosts, registered, intentPath); err != nil {
		return collectionPlan{}, err
	}
	plan, err := planCollection(cmd)
	if err != nil {
		return collectionPlan{}, err
	}
	if concurrency != nil {
		if !cmd.Flags().Changed("max-age") && concurrency.RefreshMode == "auto" && operator.DeviceAuthorization(cmd.Context()) == nil {
			maxAge = max(concurrency.ConfigTTL, concurrency.RuntimeTTL)
		}
		maxAge = concurrency.ReuseAge(maxAge, len(plan.Dimensions) > 1, true)
		for _, dim := range bootstrap.FastDimensions() {
			if slices.Contains(plan.Dimensions, dim) {
				maxAge = min(maxAge, concurrency.FastTTL)
				break
			}
		}
		plan.Concurrency = concurrency
		plan.Parallel = concurrency.Parallel
		plan.ParallelSource = concurrency.Source
	}
	plan.MaxAge = maxAge.String()
	plan.reuseAge = maxAge
	return plan, nil
}

func newCollect(e env) *cobra.Command {
	var environment string
	var intentPath, output string
	var hosts []string
	var parallel int
	var registered bool
	var ssh bootstrap.SSH
	env := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	var profile *nboot.Environment
	var concurrency *nboot.ResolvedCollection
	c := &cobra.Command{
		Use:   "collect",
		Short: "采集交换机运行配置与运行状态到快照目录",
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			profile, concurrency, err = e.prepareCollection(cmd, env, environment, parallel)
			return err
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			plan, err := resolvePlan(cmd, concurrency, hosts, registered, intentPath)
			if err != nil {
				return err
			}
			e.collectionPlan = plan
			sel, err := ncli.DeviceSelector(cmd)
			if err != nil {
				return err
			}
			hostSel, err := nd.ParseSelection(hosts, nil)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			if profile != nil {
				return collectEnvironment(cmd, e, env, *profile, intentPath, sel, hostSel, output)
			}
			explicitHosts := hosts
			if intentPath != "" || registered {
				// Explicit hosts always intersect the inventory, even without --select.
				explicitHosts = nil
			}
			dryRun, _ := cmd.Flags().GetBool("dry-run")
			if dryRun && intentPath == "" && len(explicitHosts) == 0 {
				return previewCollection(cmd, nil, plan)
			}
			targets, err := collectTargets(cmd.Context(), intentPath, explicitHosts)
			if err != nil {
				return err
			}
			targets = slices.DeleteFunc(targets, func(d nd.Device) bool { return !sel.Match(d) || !hostSel.Match(d) })
			if dryRun {
				return previewCollection(cmd, targets, plan)
			}
			if len(targets) == 0 {
				return fmt.Errorf("%w: 没有匹配的交换机", ncli.ErrNoData)
			}
			return collectBatch(cmd, e, targets, output, parallel, lazyCollector(cmd.Context(), e, ssh))
		},
	}
	c.Flags().StringVar(&environment, "environment", "", "设备清单与缓存所属环境")
	c.Flags().StringArray("select", nil, "设备选择器，可重复")
	c.Flags().Bool("all", false, "确认采集当前清单或意图的全部设备，可配合 --exclude")
	ncli.KindFlag(c)
	c.Flags().StringArray("dimension", nil, "按维度采集，可重复，默认采集所有维度和可选 VRF 信息。可选 "+strings.Join(dimensionNames(), "、"))
	ncli.SetChoices(c.Flags().Lookup("dimension"), dimensionNames()...)
	c.Flags().BoolVar(&registered, "configured-members", false, "仅采集意图中登记的 Fabric 成员")
	c.Flags().StringVar(&intentPath, "intent", "", "意图文件（采集其中全部交换机）")
	c.Flags().StringSliceVar(&hosts, "host", nil, "交换机管理地址，可重复")
	c.Flags().StringVarP(&output, "output", "o", "", "另存采集批次的导出目录")
	c.Flags().Bool("dry-run", false, "预览设备和采集维度，不连接设备")
	ncli.SetPreviewSchema(c, "fabric.collect.preview.v1")
	c.Flags().Duration("max-age", 0, "仅复用指定时长内完整、同身份的采集证据；0 表示重新采集")
	c.Flags().Bool("quiet", false, "隐藏采集进度")
	c.Flags().IntVarP(&parallel, "parallel", "p", 8, "并发数")
	sshFlags(c, &ssh)
	addRetryCommands(c, e)
	return c
}

// Load credentials only when a switch requires an actual connection.
func lazyCollector(ctx context.Context, e env, ssh bootstrap.SSH) inventory.Collector {
	open := sync.OnceValues(func() (inventory.Collector, error) {
		creds, err := e.credentials(ctx)
		if err != nil {
			return nil, err
		}
		return ssh.Collector(creds, e.collectionPlan.probes(), len(e.collectionPlan.Optional) > 0)
	})
	return func(ctx context.Context, d nd.Device) (inventory.Observation, error) {
		fetch, err := open()
		if err != nil {
			return inventory.Observation{}, err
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

func previewCollection(cmd *cobra.Command, targets []nd.Device, plan collectionPlan) error {
	if err := authorizeCollection(cmd.Context(), targets); err != nil {
		return err
	}
	plan = plan.forTargets(len(targets))
	if jsonRequested(cmd) {
		if targets == nil {
			targets = []nd.Device{}
		}
		return writeJSON(cmd, map[string]any{"targets": targets, "plan": plan, "concurrency": plan.Concurrency})
	}
	if plan.AutoDiscovery {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), "邻居采集按设备选择，优先 LLDP，必要时回退 CDP。"); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(cmd.OutOrStdout(), "设备 %d 台，并发上限 %d（%s），必要维度 %v，自动依赖 %v，按配置采集 %v，可选命令 %d 条\n", len(targets), plan.Parallel, plan.ParallelSource, plan.Required, plan.Dependencies, plan.Conditional, len(plan.Optional)); err != nil {
		return err
	}
	for _, d := range targets {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), term.SingleLine(d.Label())); err != nil {
			return err
		}
	}
	return nil
}

func writeCollectionManifest(ctx context.Context, st *store.Store, e env, collection environment.Collection, results []inventory.CollectResult) error {
	// Preserve the small receipt even after interruption. The expensive
	// preparation, database write and exports still obey the caller.
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, saveErr := st.WriteJSON(persist, "collection.json", struct {
		CollectionID string                    `json:"collection_id,omitempty"`
		Plan         collectionPlan            `json:"plan"`
		Execution    collectionExecution       `json:"execution"`
		Started      time.Time                 `json:"started_at"`
		Finished     time.Time                 `json:"finished_at"`
		Devices      []inventory.CollectResult `json:"devices"`
		Receipts     []cache.Receipt           `json:"receipts"`
	}{e.collectionID, e.collectionPlan, e.execution, collection.Started, collection.Finished, results, collectionReceipts(results)})
	return saveErr
}

func collectBatch(cmd *cobra.Command, e env, targets []nd.Device, output string, workers int, fetch inventory.Collector) error {
	if err := authorizeCollection(cmd.Context(), targets); err != nil {
		return err
	}
	if err := collection.ValidateTargets(cmd.Context(), targets); err != nil {
		return err
	}
	started := time.Now().UTC()
	reuse, err := collectionReuse(cmd.Context(), e, targets, started, e.collectionPlan.reuseAge)
	if err != nil {
		return err
	}
	layout, name, batchRoot := collectionDestination(e, output)
	refs, err := activeReferences(cmd.Context(), layout.DatabaseTarget(name), name)
	if err != nil {
		return err
	}
	st, err := store.NewBatch(batchRoot, started)
	if err != nil {
		return err
	}
	if e.collectionPlan.Parallel != workers || e.collectionPlan.ParallelSource == "" {
		e.collectionPlan.Parallel, e.collectionPlan.ParallelSource = workers, "caller"
	}
	progress, events := collectionProgress(cmd, e, len(targets))
	var active activeReads
	results, err := inventory.Collect(cmd.Context(), targets, st.Root(), name, workers, events, reuse, active.measure(fetch))
	e.execution = sampleExecution(results, active.peak)
	e.collectionPlan.Concurrency.Observe(cmd.Context())
	// Diagnostic delivery is independent of device receipts. A broken
	// progress stream must not orphan the captures that just completed.
	var progressErr error
	if progress != nil {
		progress.Close()
		progressErr = progress.Err()
	}
	if err != nil && len(results) == 0 {
		return err
	}
	// Preserve target outcomes even when no device produced a command body.

	collection := environment.NewCollection("fabric", started)
	collection.Finished = time.Now().UTC()
	if saveErr := writeCollectionManifest(cmd.Context(), st, e, collection, results); saveErr != nil {
		return errors.Join(err, saveErr, progressErr)
	}
	var deliveryErr error
	if root := layout.DatabaseTarget(name); root != "" {
		ctx, finish := app.TraceIndex(app.WithRiskLogger(cmd.Context(), ncli.OperationLogger(cmd.Context())))
		defer finish()
		ctx = app.WithCollectionPlan(ctx, e.collectionPlan.Dimensions, len(e.collectionPlan.Optional) != 0, e.collectionPlan.AutoDiscovery, workers)
		if saveErr := environment.PublishStream(profiles.WithVersionDialects(ctx), root, name, collection, fabricMembers(ctx, collection.ID, st.Root(), results, workers, refs)); saveErr != nil {
			return errors.Join(err, saveErr, progressErr, reportCollection(cmd, e, st.Root(), results))
		}
		e.collectionID = collection.ID
		for i := range results {
			results[i].Receipt.BatchStored = true
			results[i].Retryable = !app.IsCollectionRetry(ctx) && inventory.CanRetryCollection(results[i].Receipt)
		}
		if manifestErr := writeCollectionManifest(cmd.Context(), st, e, collection, results); manifestErr != nil {
			e.deliveryFailures = append(e.deliveryFailures, "manifest")
			deliveryErr = manifestErr
		}
	}
	return deliverCollection(cmd.Context(), cmd, e, layout, name, st, output, started, results, err, deliveryErr, progressErr)
}

func deliverCollection(persist context.Context, cmd *cobra.Command, e env, layout nboot.Env, name string, st *store.Store, output string, started time.Time, results []inventory.CollectResult, err, deliveryErr, progressErr error) error {
	reportPath := st.Root()
	if layout.Managed() {
		hasEvidence := slices.ContainsFunc(results, func(r inventory.CollectResult) bool { return r.Error == "" && r.Succeeded > 0 })
		if err == nil && hasEvidence && deliveryErr == nil {
			path, linkErr := environment.Path(layout.DatabaseTarget(name), name)
			if linkErr == nil {
				e.latest, linkErr = environment.PublishLatest(persist, path, name, "fabric", e.collectionID, layout.Paths(name).Collections(), st.Root())
			}
			if linkErr != nil {
				e.deliveryFailures = append(e.deliveryFailures, "latest")
				deliveryErr = linkErr
			}
		}
		if cmd.Flags().Changed("output") && output != layout.Paths(name).Batches() && !slices.Contains(e.deliveryFailures, "manifest") {
			exported, exportErr := exportBatch(persist, st, output, name, started, results, layout.DatabaseTarget(name), e.collectionID)
			if exportErr != nil {
				e.deliveryFailures = append(e.deliveryFailures, "export")
				deliveryErr = errors.Join(deliveryErr, exportErr)
			} else {
				reportPath = exported
			}
		}
	}
	if progressErr != nil {
		e.deliveryFailures = append(e.deliveryFailures, "progress")
	}
	if deliveryErr != nil && e.collectionID != "" {
		deliveryErr = exit(ExitIncomplete, "批次 %s 已提交，派生输出 %v 失败，请从原批次恢复：%v", e.collectionID, e.deliveryFailures, deliveryErr)
	}
	return errors.Join(err, reportCollection(cmd, e, reportPath, results), deliveryErr, progressErr)
}

func collectionProgress(cmd *cobra.Command, e env, total int) (*term.BatchProgress, batch.Events[inventory.CollectResult]) {
	var progress *term.BatchProgress
	var events batch.Events[inventory.CollectResult]
	if quiet, _ := cmd.Flags().GetBool("quiet"); !quiet {
		progress = term.NewBatchProgress(cmd.Context(), e.stderr, e.environ["TERM"] == "dumb")
		progress.Begin("采集快照", total)
		events.Started = func(d nd.Device) { progress.Start(d.Mgmt) }
		events.Finished = func(r batch.Result[inventory.CollectResult]) {
			progress.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded)
		}
	}
	return progress, events
}

// exportBatch copies verified captures and publishes the summary last. A failed
// export leaves the environment's batch and its receipts available for review.
func exportBatch(ctx context.Context, st *store.Store, output, name string, started time.Time, results []inventory.CollectResult, dataRoot, collectionID string) (string, error) {
	export, err := store.NewBatch(output, started)
	if err != nil {
		return "", err
	}
	for _, r := range results {
		if r.Commands == 0 {
			continue
		}
		d := r.Receipt.Device
		c, err := snapshot.ReadExport(ctx, filepath.Join(st.Root(), r.Mgmt), name, d)
		if err != nil {
			return "", err
		}
		if err := snapshot.WriteExport(ctx, filepath.Join(export.Root(), r.Mgmt), name, d, c); err != nil {
			return "", err
		}
	}
	summary, err := st.Read(ctx, "collection.json", store.DefaultLimit)
	if err != nil {
		return "", err
	}
	// The external manifest is a durable reference. Acquire its hold before
	// publishing, and retain it on ambiguous write errors (e.g. directory sync).
	path, err := environment.Path(dataRoot, name)
	if err != nil {
		return "", err
	}
	db, err := environment.OpenWriter(ctx, path, name)
	if err != nil {
		return "", err
	}
	hold := environment.Hold{CollectionID: collectionID, Kind: "fabric-export", Owner: string(evidence.DigestString(export.Root()))}
	if err := errors.Join(db.SetHolds(ctx, []environment.Hold{hold}, true), db.Close()); err != nil {
		return "", err
	}
	if _, err := export.Write(ctx, "collection.json", summary); err != nil {
		return "", err
	}
	return export.Root(), nil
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
		if err := writeJSON(cmd, map[string]any{"concurrency": e.collectionPlan.Concurrency, "collection_id": e.collectionID, "committed": e.collectionID != "", "latest": e.latest, "delivery_failures": append([]string{}, e.deliveryFailures...), "plan": e.collectionPlan, "execution": e.execution, "path": path, "devices": results, "failed": failed, "receipts": collectionReceipts(results)}); err != nil {
			return err
		}
	} else {
		if e.collectionID != "" {
			if _, err := fmt.Fprintf(e.stdout, "采集批次 %s\n", e.collectionID); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(e.stdout, "并发上限 %d（%s），实时读取峰值 %d，采样跨度 %d 毫秒\n", e.collectionPlan.Parallel, e.collectionPlan.ParallelSource, e.execution.PeakParallel, e.execution.SampleSpanMS); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(e.stdout, "采集完成：%d 台成功，%d 台失败；命令 %d 条成功，%d 条被拒\n快照目录 %s\n", len(results)-failed, failed, succeededCommands, rejectedCommands, path); err != nil {
			return err
		}
	}
	if failed > 0 {
		return exit(ExitIncomplete, "")
	}
	return nil
}

func collectTargets(ctx context.Context, intentPath string, hosts []string) ([]nd.Device, error) {
	targets := make(map[netip.Addr]nd.Device, len(hosts))
	for _, h := range hosts {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return nil, fmt.Errorf("%w: 管理地址 %q 无效", ncli.ErrUsage, h)
		}
		targets[a] = bootstrap.Switch(a)
	}
	in, err := bootstrap.ReadIntent(ctx, intentPath)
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
	in, err := bootstrap.ReadIntent(cmd.Context(), f.intent)
	if err != nil {
		return nil, err
	}
	scope, err := topologyScope(cmd, in)
	if err != nil {
		return nil, err
	}
	opt := inventory.LoadOptions{Scope: scope, Set: e.sets[f.snapshot], AllowPartial: partial, SubnetBits: f.bits, Dimensions: dims}
	if scope == nil {
		opt.ObservedRegion, opt.ObservedSwitch, opt.SecondRegion = inspectionScope(cmd)
	}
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
		dims := dims
		if cmd.Name() == "topology" && f.intent == "" {
			dims = []evidence.Dimension{device.DimConfig, device.DimLLDP, device.DimCDP, device.DimInterfaces}
		}
		if f.snapshot != "" && !f.read.Live {
			fleet, err := f.load(cmd, e, dims, true)
			if err != nil {
				return err
			}
			renderErr := render(cmd, args, fleet)
			if fleet.ReadFailed {
				fleetFreshness(cmd, e.stderr, fleet.Freshness)
				return errors.Join(incompleteResult("evidence_incomplete", "部分设备缺少所需证据"), renderErr)
			}
			return renderErr
		}
		fleet, readErr := environmentFleet(cmd, e, f.fleetFlags, f.read, dims)
		if fleet == nil {
			return readErr
		}
		fleetFreshness(cmd, e.stderr, fleet.Freshness)
		if readErr != nil && len(fleet.Switches) == 0 && fleet.Intent == nil {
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
			if req.Baseline, err = bootstrap.ReadBaseline(cmd.Context(), basePath); err != nil {
				return err
			}
			if req.Policy, err = bootstrap.ReadPolicy(cmd.Context(), policyPath); err != nil {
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
		if cmd.Name() == "check" {
			peerAssumptions(cmd, e, fleet)
		}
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
			receipt := map[string]any{"saved": false, "dry_run": true, "bytes": len(body), "digest": evidence.DigestOf(body), "preview": string(body)}
			maps.Copy(receipt, detail)
			return writeJSON(cmd, receipt)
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
		receipt := map[string]any{"saved": true, "dry_run": false, "path": path, "bytes": len(body), "digest": evidence.DigestOf(body)}
		maps.Copy(receipt, detail)
		return writeJSON(cmd, receipt)
	}
	return term.Printf(cmd.OutOrStdout(), "已保存 %s  ·  %d 字节\n", term.SingleLine(path), len(body))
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
			profile := assure.DeriveBaseline(fleet)
			body, err := baseline.Encode(profile)
			if err != nil {
				return err
			}
			return writeOutputReceipt(cmd, output, body, map[string]any{"baseline": profile})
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
			detail := map[string]any{"intent": in, "conflicts": conflicts, "valid": validation == nil}
			if validation != nil {
				detail["validation_error"] = validation.Error()
			}
			if err := writeOutputReceipt(cmd, output, body, detail); err != nil {
				return err
			}
			out := e.stdout
			if output == "" || output == "-" {
				out = e.stderr
			}
			if !jsonRequested(cmd) {
				if err := report.Conflicts(out, conflicts); err != nil {
					return err
				}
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
	if err := bindFleet(cmd.Context(), e, fleet, e.sets[f.fleet.snapshot]); err != nil {
		return err
	}
	base, err := bootstrap.ReadBaseline(cmd.Context(), f.baseline)
	if err != nil {
		return err
	}
	now := time.Now()
	rec, err := f.record.record(e, now)
	if err != nil {
		return err
	}
	procedure, err := bootstrap.SaveProcedure(f.saveStartup)
	if err != nil {
		return err
	}
	b, err := review.PlanContext(cmd.Context(), review.PlanRequest{
		Fleet: fleet, Snapshot: snapshotDigest(f.fleet.snapshot), Baseline: base, Region: f.region, Switches: f.switches,
		Prune: f.prune, SaveProcedure: procedure, Strategy: f.strategy, Now: now, Change: rec,
	})
	if err != nil {
		return err
	}
	machine := jsonRequested(cmd)
	outcome := planOutcome(b)
	if !machine {
		printBundle(e, b)
	}
	if !f.savePlan || outcome != nil || len(b.Items) == 0 {
		return f.unsavedPlan(cmd, e, b, outcome)
	}
	st, err := store.Open(filepath.Join(f.plans, b.ID))
	if err != nil {
		return err
	}
	if err := review.WriteBundle(cmd.Context(), st, b); err != nil {
		return err
	}
	if err := e.indexSavedPlan(cmd, b.ID); err != nil {
		return err
	}
	h := planHandoffFor(cmd, b)
	if machine {
		return writeChange(cmd, "plan", map[string]any{"plan": reviewBundle(b), "path": st.Root(), "saved": true, "handoff": h})
	}
	_, _ = fmt.Fprintf(e.stdout, "\n计划 %s 已写入 %s\n%s\n", b.ID, st.Root(), h.Message)
	return nil
}

func (f *changeOptions) unsavedPlan(cmd *cobra.Command, e env, b *review.Bundle, outcome error) error {
	action := "plan"
	h := planHandoffInfo{Owner: b.ExecutionOwner}
	if !f.savePlan {
		action = "plan_preview"
	}
	switch {
	case outcome != nil:
		h.Action, h.Message = "blocked", "有设备拒绝规划，未保存。请核对拒绝原因后重新预览。"
	case len(b.Items) == 0:
		h.Action, h.Message = "unchanged", "设备已符合意图，无需保存或下发。"
	default:
		h.Action, h.Message = "preview", "仅预览，未保存。核对后在原命令增加 --save-plan，以保存时生成的计划摘要为准。"
	}
	if jsonRequested(cmd) {
		if err := writeChange(cmd, action, map[string]any{"plan": reviewBundle(b), "path": "", "saved": false, "handoff": h}); err != nil {
			return err
		}
	} else {
		_, _ = fmt.Fprintln(e.stdout, h.Message)
	}
	return outcome
}

func planOutcome(b *review.Bundle) error {
	if b != nil && len(b.Refused) > 0 {
		return incompleteResult("plan_refused", fmt.Sprintf("%d 台交换机拒绝规划", len(b.Refused)))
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

type reviewedPlan struct {
	*review.Bundle
	Steps    []change.Envelope `json:"steps"`
	RiskCode string            `json:"risk_code"`
	Handoff  *planHandoffInfo  `json:"handoff,omitempty"`
}

// reviewBundle includes the vendor commands, inverses and dependencies for JSON review.
func reviewBundle(b *review.Bundle) reviewedPlan {
	r := reviewedPlan{Bundle: b, RiskCode: b.Risk.Class.Code()}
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
			if it.SaveProcedure != "" {
				_, _ = fmt.Fprintf(w, "  %s 保存规程 %s\n", m.Name, it.SaveProcedure)
			}
			var parts []string
			for k, n := range it.Summary {
				parts = append(parts, fmt.Sprintf("%s×%d", k, n))
			}
			_, _ = fmt.Fprintf(w, "  %s [%s] %d 条命令：%s%s\n", m.Name, m.Role, len(it.Plan.Commands()), strings.Join(slices.Sorted(slices.Values(parts)), "，"), impactText(it))
		}
	}
}

func filterCheck(rep check.Report, f *inventory.Fleet, only, severity string) (check.Report, error) {
	view, err := assure.FilterCheck(rep, f, only, severity)
	if err != nil {
		return rep, exit(ExitError, "%v", err)
	}
	return view, nil
}

func collectionDestination(e env, output string) (nboot.Env, string, string) {
	layout := nboot.Env{App: bootstrap.App, Home: e.home, Environ: e.environ}
	name := e.environmentName
	if name == "" {
		name = layout.EnvironmentName(nil)
	}
	batchRoot := output
	if layout.Managed() {
		batchRoot = layout.Paths(name).Batches()
	}

	return layout, name, batchRoot
}

func printParseSummary(cmd *cobra.Command, sw *device.Switch) error {
	w := cmd.OutOrStdout()
	dims := sw.Coverage.Dimensions()
	if len(dims) == 0 {
		return term.Printf(w, "未解析出可用证据\n")
	}
	s := sw.State
	counts := map[evidence.Dimension]int{
		device.DimLLDP: len(s.LLDP), device.DimCDP: len(s.Neighbors),
		device.DimNVEPeers: len(s.NVEPeers), device.DimNVEVNIs: len(s.NVEVNIs),
		device.DimBGP: len(s.BGP.Neighbors), device.DimOSPF: len(s.OSPF),
		device.DimInterfaces: len(s.Interfaces), device.DimPortChannels: len(s.PortChannels),
		device.DimMACs: len(s.MACs), device.DimMACIPs: len(s.MACIPs), device.DimL2Routes: len(s.L2Routes),
	}
	for _, dim := range dims {
		state := sw.Coverage.Status(dim)
		detail := ""
		if n, ok := counts[dim]; ok && state.Usable() {
			detail = fmt.Sprintf("  ·  解析 %d 条", n)
		}
		if dim == device.DimVPC && s.VPC != nil && state.Usable() {
			detail = fmt.Sprintf("  ·  域 %d  %s", s.VPC.DomainID, term.SingleLine(s.VPC.PeerStatus))
		}
		if err := term.Printf(w, "%s  %s%s\n", strings.ToUpper(string(dim)), workflowText(string(state)), detail); err != nil {
			return err
		}
	}
	return nil
}
