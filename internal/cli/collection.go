package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/workflow"
)

type collectFlags struct {
	environment string
	output      string
	parallel    int
	maxAge      time.Duration
	ssh         bootstrap.SSH
}

func (f *collectFlags) bind(c *cobra.Command, collect *bool) {
	c.Flags().StringVar(&f.environment, "environment", "", "设备清单与配置归档所属环境")
	c.Flags().StringArray("select", nil, "选择交换机，可重复（管理 IP、网段、名称、site=区域、role=角色）")
	c.Flags().IntVarP(&f.parallel, "parallel", "p", 8, "采集并发数")
	c.Flags().StringVar(&f.output, "collection-dir", "", "采集批次根目录")
	ncli.CollectionFlags(c.Flags(), collect, &f.maxAge)
	sshFlags(c, &f.ssh)
}

type collectedBatch = snapshot.Batch

func (f *collectFlags) run(cmd *cobra.Command, e env, intent string) (collectedBatch, error) {
	var b collectedBatch
	if f.parallel < 1 || f.parallel > batch.MaxWorkers {
		return b, fmt.Errorf("--parallel 取值范围 1–%d", batch.MaxWorkers)
	}
	if err := ncli.ValidateCollection(true, f.maxAge); err != nil {
		return b, err
	}
	out := e.stderr
	if quiet, _ := cmd.Flags().GetBool("quiet"); quiet {
		out = io.Discard
	}
	fmt.Fprintln(out, "正在读取 Fabric 采集目标…")
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	profile, err := layout.ReadEnvironment(cmd.Context(), f.environment, "")
	if err != nil {
		return b, err
	}
	if profile != nil {
		b.Environment = profile.Name
	}
	targets, dial, err := resolveCollectionTargets(cmd, layout, profile, intent)
	if err != nil {
		return b, err
	}
	now := time.Now()
	reused, err := workflow.Reusable(cmd.Context(), store.LatestDir(f.output), b.Environment, targets, now, f.maxAge)
	if err != nil {
		return b, err
	}
	if len(reused) > 0 {
		fmt.Fprintf(out, "复用 %d 台在 %s 内完整采集的证据\n", len(reused), f.maxAge)
	}
	if dial == nil && len(reused) < len(targets) {
		creds, err := e.credentials(cmd.Context())
		if err != nil {
			return b, err
		}
		dial, err = f.ssh.Collector(creds)
		if err != nil {
			return b, err
		}
	}
	st, err := store.NewCollectionBatch(f.output, now)
	if err != nil {
		return b, exit(ExitIncomplete, "%s", err)
	}
	fmt.Fprintf(out, "采集目标 %d 台，并发 %d\n", len(targets), min(f.parallel, len(targets)))
	progress := term.NewBatchProgress(cmd.Context(), out, e.environ["TERM"] == "dumb")
	progress.Begin("采集快照", len(targets))
	b.Path, b.StartedAt = st.Root(), now.UTC()
	b.Devices, err = workflow.Collect(cmd.Context(), workflow.CollectRequest{Targets: targets, Dial: dial, Root: b.Path, Parallel: f.parallel, Reused: reused, Started: progress.Start, Finished: progress.Finish})
	progress.Close()
	if cmd.Context().Err() != nil {
		return b, exit(ExitSignal, "")
	}
	if err != nil {
		return b, exit(ExitIncomplete, "%s", err)
	}
	return publishCollection(cmd.Context(), b, st, out)
}

func publishCollection(ctx context.Context, b collectedBatch, st *store.CollectionBatch, out io.Writer) (collectedBatch, error) {
	for _, r := range b.Devices {
		if r.Error != "" {
			b.Failed++
			fmt.Fprintf(out, "%s 采集失败：%s（已取得 %d 条命令）\n", r.Mgmt, r.Error, r.Commands)
		}
	}
	b.FinishedAt = time.Now().UTC()
	if _, err := st.WriteJSON(ctx, "collection.json", b); err != nil {
		return b, exit(ExitIncomplete, "%s", err)
	}
	if slices.ContainsFunc(b.Devices, func(r workflow.CollectResult) bool { return r.Stored && r.Commands > 0 }) {
		var err error
		b.Latest, err = st.Publish(ctx)
		if err != nil {
			return b, exit(ExitIncomplete, "%s", err)
		}
	}
	return b, nil
}

// resolveCollectionTargets separates inventory membership from intent used to identify switches in a query.
func resolveCollectionTargets(cmd *cobra.Command, layout nboot.Env, profile *nboot.Environment, intentPath string) ([]ndevice.Device, func(netip.Addr) workflow.Collector, error) {
	if profile != nil && cmd.Name() == "collect" {
		if cmd.Flags().Changed("intent") {
			return nil, nil, errors.New("环境采集使用设备清单，请用 --select 选择设备")
		}
		return environmentTargets(cmd, layout, *profile, nil)
	}
	in, err := bootstrap.ReadIntent(intentPath)
	if err != nil {
		return nil, nil, err
	}
	if profile != nil {
		return environmentTargets(cmd, layout, *profile, in)
	}
	targets, err := collectTargets(in, cmd)
	return targets, nil, err
}

func collectTargets(in *fabric.Intent, cmd *cobra.Command) ([]ndevice.Device, error) {
	var candidates []ndevice.Device
	if in != nil {
		for _, r := range in.Regions {
			for _, s := range r.Switches {
				candidates = append(candidates, workflow.IntentDevice(r, s))
			}
		}
	} else {
		region, _ := cmd.Flags().GetString("region")
		only, _ := cmd.Flags().GetString("switch")
		if region != "" || only != "" {
			return nil, fmt.Errorf("按区域或交换机名称采集需要 --intent 或 --environment")
		}
		expr, _ := cmd.Flags().GetStringArray("select")
		var err error
		if candidates, err = directTargets(expr); err != nil {
			return nil, err
		}
	}
	return selectedSwitches(cmd, candidates, nil)
}

// selectedSwitches intersects the query's region and switch with every inventory selector before dialing.
func selectedSwitches(cmd *cobra.Command, candidates []ndevice.Device, in *fabric.Intent) ([]ndevice.Device, error) {
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return nil, err
	}
	region, _ := cmd.Flags().GetString("region")
	only, _ := cmd.Flags().GetString("switch")
	bits, _ := cmd.Flags().GetInt("subnet-bits")
	targets := workflow.CollectionTargets(in, candidates, sel, region, only, bits)
	if len(targets) == 0 {
		return nil, fmt.Errorf("没有匹配的采集目标，请检查设备范围")
	}
	return targets, nil
}

// Direct collection needs at least one concrete management address per include clause.
// Other terms still restrict that clause through the shared device selector.
func directTargets(expr []string) ([]ndevice.Device, error) {
	seen := map[netip.Addr]bool{}
	var out []ndevice.Device
	for _, input := range expr {
		hasAddress := false
		for _, term := range strings.FieldsFunc(input, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			a, err := netip.ParseAddr(term)
			if err != nil {
				continue
			}
			a = a.Unmap()
			hasAddress = true
			if !seen[a] {
				d := bootstrap.Switch(a)
				d.Vendor = "cisco"
				out = append(out, d)
				seen[a] = true
			}
		}
		if !hasAddress {
			return nil, fmt.Errorf("--select %q 需要带交换机清单的 --intent；独立采集可直接指定管理 IP", input)
		}
	}
	return out, nil
}

func newCollect(e env) *cobra.Command {
	var f collectFlags
	var intent string
	c := &cobra.Command{Use: "collect", Short: "采集交换机的运行配置与运行状态", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		b, err := f.run(cmd, e, intent)
		if err != nil {
			return err
		}
		if jsonRequested(cmd) {
			err = writeJSON(cmd, b)
		} else {
			_, err = fmt.Fprintln(e.stdout, term.SingleLine(cmp.Or(b.Latest, b.Path)))
		}
		if err != nil {
			return err
		}
		return outcome(b.Failed > 0, false)
	}}
	c.Flags().StringVar(&intent, "intent", "", "意图文件及目标清单")
	f.bind(c, nil)
	return c
}

type fleetFlags struct {
	keepRunningConfigs bool
	snapshot, intent   string
	bits               int

	collection  *collectedBatch
	environment string
	layout      nboot.Env
}

// queryEvidence is invocation-local. Capture times come from verified sidecars.
type queryEvidence struct {
	Path       string          `json:"path"`
	ObservedAt time.Time       `json:"observed_at,omitzero"`
	Source     cache.Source    `json:"source"`
	Collection *collectedBatch `json:"collection,omitempty"`
	incomplete bool
}
type observationKey struct{}

func observationOf(cmd *cobra.Command) *queryEvidence {
	v, _ := cmd.Context().Value(observationKey{}).(*queryEvidence)
	return v
}

func (f *fleetFlags) bind(c *cobra.Command, needIntent bool) {
	c.Flags().StringVar(&f.snapshot, "snapshot", "", "读取指定快照（默认最新批次）")
	c.Flags().StringVar(&f.intent, "intent", "", "意图文件")
	c.Flags().IntVar(&f.bits, "subnet-bits", 24, "无意图时按管理地址前缀长度划分区域")
	if needIntent {
		_ = c.MarkFlagRequired("intent")
	}
}

func (f *fleetFlags) bindQuery(c *cobra.Command, e env, needIntent bool) {
	f.bind(c, needIntent)
	var collect bool
	var cf collectFlags
	cf.bind(c, &collect)
	c.Flags().Bool("offline", false, "仅读取已保存的证据")
	c.MarkFlagsMutuallyExclusive("offline", "collect")
	c.MarkFlagsMutuallyExclusive("snapshot", "environment")
	run := c.RunE
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if err := ncli.ValidateCollection(collect, cf.maxAge); err != nil {
			return err
		}
		if err := validateThreshold(cmd); err != nil {
			return err
		}
		o := &queryEvidence{Source: cache.SourceStored}
		cmd.SetContext(context.WithValue(cmd.Context(), observationKey{}, o))
		if collect {
			if err := f.acquire(cmd, e, cf, o); err != nil {
				return err
			}
		} else {
			if !cmd.Flags().Changed("snapshot") {
				f.environment = cf.environment
				f.layout = nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
			}
			for _, flag := range []string{"collection-dir", "parallel", "port", "known-hosts", "host-key-policy", "login-timeout", "command-timeout"} {
				if cmd.Flags().Changed(flag) {
					return fmt.Errorf("--%s 需要 --collect", flag)
				}
			}
		}
		err := run(cmd, args)
		if err != nil {
			return err
		}
		return outcome(o.incomplete || (f.collection != nil && f.collection.Failed > 0), false)
	}
}

func (f *fleetFlags) acquire(cmd *cobra.Command, e env, cf collectFlags, o *queryEvidence) error {
	if cmd.Flags().Changed("snapshot") {
		return errors.New("--collect 与 --snapshot 不能同时使用")
	}
	b, err := cf.run(cmd, e, f.intent)
	if err != nil {
		return err
	}
	f.snapshot, f.collection = b.Path, &b
	o.Source, o.Path, o.Collection = cache.SourceCollected, b.Path, &b
	if len(b.Devices) > 0 && !slices.ContainsFunc(b.Devices, func(r workflow.CollectResult) bool { return r.Source != cache.SourceReused }) {
		o.Source = cache.SourceReused
	}

	if !jsonRequested(cmd) {
		fmt.Fprintf(e.stderr, "采集目录：%s\n", term.SingleLine(cmp.Or(b.Latest, b.Path)))
	}
	if !slices.ContainsFunc(b.Devices, func(r workflow.CollectResult) bool { return r.Commands > 0 && r.Stored }) {
		return missingEvidence(cmd, b.Path, "本批没有可检查的设备回显")
	}
	return nil
}

func (f *fleetFlags) load(cmd *cobra.Command, dims []evidence.Dimension) (*workflow.Fleet, error) {
	in, err := bootstrap.ReadIntent(f.intent)
	if err != nil {
		return nil, err
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return nil, err
	}
	opt := workflow.LoadOptions{KeepRunningConfigs: f.keepRunningConfigs, Selector: sel, SubnetBits: f.bits, Dimensions: dims, AllowPartial: observationOf(cmd) != nil || cmd.CommandPath() == "fabric collection status"}
	var fleet *workflow.Fleet
	path := f.snapshot
	if f.environment != "" {
		fleet, err = storedEnvironment(cmd.Context(), f.layout, f.environment, in, opt)
		if errors.Is(err, ncli.ErrUsage) {
			return nil, err
		}
		if err != nil {
			return nil, missingEvidence(cmd, f.environment, err.Error())
		}
		path = fleet.Batch.Path
	} else {
		if path == "" {
			return nil, missingEvidence(cmd, "", "缺少设备快照，运行 fabric collect 采集")
		}
		path, err = filepath.EvalSymlinks(path)
		if err != nil || path == "" {
			return nil, missingEvidence(cmd, f.snapshot, fmt.Sprintf("没有可读快照 %q，使用 fabric collect 采集", f.snapshot))
		}
		f.snapshot = path
		fleet, err = workflow.LoadSnapshot(cmd.Context(), path, in, opt)
		if err != nil {
			return nil, missingEvidence(cmd, path, fmt.Sprintf("读取快照：%v", err))
		}
	}
	if len(fleet.Switches) == 0 {
		return nil, missingEvidence(cmd, path, "没有匹配的设备证据，请检查 --select 或运行 fabric collect")
	}
	if o := observationOf(cmd); o != nil {
		o.Path = path
		o.observe(cmd, fleet, dims)
	}
	return fleet, nil
}

// missingEvidence keeps a valid query response when its source is unavailable.
func missingEvidence(cmd *cobra.Command, path, message string) error {
	if o := observationOf(cmd); o != nil {
		o.Path, o.Source, o.incomplete = path, cache.SourceUnavailable, true
		if jsonRequested(cmd) {
			var result any
			switch cmd.Name() {
			case "health":
				result = map[string]any{"regions": []any{}}
			case "check":
				result = map[string]any{"switches": map[string]any{}, "fabrics": map[string]any{}}
			}
			if err := writeJSON(cmd, result); err != nil {
				return err
			}
		}
	}
	return exit(ExitIncomplete, "%s", message)
}

func (o *queryEvidence) observe(cmd *cobra.Command, fleet *workflow.Fleet, dims []evidence.Dimension) {
	requested := dims
	if requested == nil {
		requested = device.Dimensions()
	}
	hasTime := true
	for _, sw := range fleet.Switches {
		at := fleet.Observed[sw.Mgmt]
		if at.IsZero() {
			hasTime = false
		} else if o.ObservedAt.IsZero() || at.Before(o.ObservedAt) {
			o.ObservedAt = at
		}
		if !sw.Coverage.Complete(requested...) {
			o.incomplete = true
		}
	}
	if !hasTime {
		o.ObservedAt = time.Time{}
	}
	if !jsonRequested(cmd) {
		if o.ObservedAt.IsZero() {
			fmt.Fprintln(cmd.ErrOrStderr(), "证据观测时间未知")
		} else {
			fmt.Fprintf(cmd.ErrOrStderr(), "证据观测时间 %s（所用命令中最早）\n", o.ObservedAt.Local().Format(time.DateTime))
		}
	}
}

func newCollection(e env) *cobra.Command {
	group := &cobra.Command{Use: "collection", Short: "查看已保存的采集批次"}
	var f fleetFlags
	status := &cobra.Command{Use: "status", Short: "查看批次、交换机覆盖和失败原因", RunE: func(cmd *cobra.Command, _ []string) error {
		if err := f.useRecentAttempt(cmd); err != nil {
			return err
		}
		fleet, err := f.load(cmd, nil)
		if err != nil {
			return err
		}
		path := fleet.Batch.Path
		type row struct {
			Name       string            `json:"name"`
			Mgmt       netip.Addr        `json:"mgmt"`
			ObservedAt time.Time         `json:"observed_at,omitzero"`
			Coverage   evidence.Coverage `json:"coverage"`
			Error      string            `json:"error,omitempty"`
		}
		result := struct {
			Path       string    `json:"path"`
			FinishedAt time.Time `json:"finished_at,omitzero"`
			Devices    []row     `json:"devices"`
		}{Path: path}
		var incomplete bool
		var failed = map[string]string{}
		b := fleet.Batch
		result.FinishedAt = b.FinishedAt
		for _, d := range b.Devices {
			failed[d.Mgmt] = d.Error
		}
		table := term.NewTable("交换机", "管理地址", "已覆盖维度", "观测时间", "最近状态")
		for _, sw := range fleet.Switches {
			errorCode := cmp.Or(fleet.ReadErrors[sw.Mgmt], failed[sw.Key()])
			result.Devices = append(result.Devices, row{sw.Name, sw.Mgmt, fleet.Observed[sw.Mgmt], sw.Coverage, errorCode})
			n := len(device.Dimensions()) - len(sw.Coverage.Missing(device.Dimensions()...))
			if n < len(device.Dimensions()) || errorCode != "" {
				incomplete = true
			}
			at := "未知"
			if seen := fleet.Observed[sw.Mgmt]; !seen.IsZero() {
				at = seen.Local().Format(time.DateTime)
			}
			table.Add(sw.Name, sw.Key(), fmt.Sprintf("%d/%d", n, len(device.Dimensions())), at, cmp.Or(errorCode, "已读取"))
		}
		if jsonRequested(cmd) {
			err = writeJSON(cmd, result)
		} else {
			fmt.Fprintln(e.stdout, path)
			if !b.FinishedAt.IsZero() {
				fmt.Fprintf(e.stdout, "批次完成 %s\n", b.FinishedAt.Local().Format(time.DateTime))
			}
			_, err = table.Render(e.stdout, 0)
		}
		if err != nil {
			return err
		}
		return outcome(incomplete, false)
	}}
	f.bind(status, false)
	status.Flags().StringArray("select", nil, "选择交换机，可重复")
	group.AddCommand(status)
	return group
}

// useRecentAttempt includes all-failed batches, while ordinary queries use latest.
func (f *fleetFlags) useRecentAttempt(cmd *cobra.Command) error {
	if cmd.Flags().Changed("snapshot") || f.snapshot == "" {
		return nil
	}
	path, err := store.LatestBatch(filepath.Dir(f.snapshot), func(dir string) (bool, error) {
		b, err := snapshot.ReadBatch(cmd.Context(), dir)
		if err != nil {
			return false, err
		}
		return b.Devices != nil, nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return exit(ExitIncomplete, "读取采集批次：%s", err)
	}
	f.snapshot = path
	return nil
}

func severityFlag(c *cobra.Command) {
	c.Flags().String("fail-on", "", "达到指定严重级时返回 3（critical、high、medium、low、info）")
}
func validateThreshold(cmd *cobra.Command) error {
	if f := cmd.Flags().Lookup("severity"); f != nil && f.Changed {
		if _, err := assess.ParseSeverity(f.Value.String()); err != nil {
			return fmt.Errorf("--severity 支持 critical、high、medium、low、info")
		}
	}
	if f := cmd.Flags().Lookup("fail-on"); f != nil && f.Changed {
		if _, err := assess.ParseSeverity(f.Value.String()); err != nil {
			return fmt.Errorf("--fail-on 支持 critical、high、medium、low、info")
		}
	}
	return nil
}
func assessmentOutcome(cmd *cobra.Command, incomplete bool, findings []assess.Finding) error {
	if o := observationOf(cmd); o != nil {
		incomplete = incomplete || o.incomplete
	}
	floor, _ := cmd.Flags().GetString("fail-on")
	if floor == "" {
		return outcome(incomplete, false)
	}
	threshold, _ := assess.ParseSeverity(floor)
	return outcome(incomplete, slices.ContainsFunc(findings, func(f assess.Finding) bool { return f.Severity >= threshold }))
}
func outcome(incomplete, hit bool) error {
	if n := ncli.Outcome(incomplete, hit); n != ExitOK {
		return exit(n, "")
	}
	return nil
}
