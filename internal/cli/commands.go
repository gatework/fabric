package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/change"
	ncli "github.com/gatework/netops/cli"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/term"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/baseline"
	"github.com/gatework/fabric/check"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/report"
	"github.com/gatework/fabric/rollout"
	"github.com/gatework/fabric/vendors/nxos"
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
			body, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			text := snapshot.Clean(string(body), show, "")
			if show == "" {
				cfg, err := nxos.ParseConfig(cmd.Context(), text)
				if err != nil {
					return err
				}
				return writeJSON(cmd, cfg)
			}
			for _, p := range nxos.Probes() {
				if p.Command == show {
					sw := &device.Switch{}
					nxos.Observe(cmd.Context(), sw, p.Dimension, text)
					return writeJSON(cmd, sw)
				}
			}
			return fmt.Errorf("%w: 不支持的命令 %q", ncli.ErrUsage, show)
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
	var selectors []string
	var intentPath, output string
	var hosts []string
	var parallel int
	var ssh bootstrap.SSH
	c := &cobra.Command{
		Use:   "collect",
		Short: "采集交换机运行配置与运行状态到快照目录",
		RunE: func(cmd *cobra.Command, _ []string) error {
			env := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
			profile, err := env.ReadEnvironment(cmd.Context(), environment, "")
			if err != nil {
				return err
			}
			if profile != nil {
				if cmd.Flags().Changed("intent") {
					return fmt.Errorf("%w: 环境采集使用设备清单，请用 --select 选择设备", ncli.ErrUsage)
				}
				return collectEnvironment(cmd, e, env, *profile, append(selectors, hosts...), output, parallel)
			}
			if len(selectors) > 0 || cmd.Flags().Changed("exclude") {
				return fmt.Errorf("%w: --select / --exclude 需要设备环境", ncli.ErrUsage)
			}
			if len(hosts) > 0 && !cmd.Flags().Changed("intent") {
				// A configured intent names the default targets; explicit
				// hosts replace them instead of adding to them.
				intentPath = ""
			}
			targets, err := collectTargets(intentPath, hosts)
			if err != nil {
				return err
			}
			creds, err := e.credentials(cmd.Context())
			if err != nil {
				return err
			}
			dial, err := ssh.Collector(creds)
			if err != nil {
				return err
			}
			return collectBatch(cmd, e, targets, output, parallel, dial)
		},
	}
	c.Flags().StringVar(&environment, "environment", "", "设备清单与缓存所属环境")
	c.Flags().StringArrayVar(&selectors, "select", nil, "设备选择器，可重复")
	c.Flags().StringVar(&intentPath, "intent", "", "意图文件（采集其中全部交换机）")
	c.Flags().StringSliceVar(&hosts, "host", nil, "交换机管理地址，可重复")
	c.Flags().StringVarP(&output, "output", "o", "snapshots", "快照根目录")
	c.Flags().IntVarP(&parallel, "parallel", "p", 8, "并发数")
	sshFlags(c, &ssh)
	return c
}

func collectBatch(cmd *cobra.Command, e env, targets []nd.Device, output string, workers int, fetch workflow.Collector) error {
	st, err := store.NewBatch(output, time.Now())
	if err != nil {
		return err
	}
	progress := term.NewBatchProgress(cmd.Context(), e.stderr, e.environ["TERM"] == "dumb")
	progress.Begin("采集快照", len(targets))
	events := batch.Events[workflow.CollectResult]{
		Started: func(d nd.Device) { progress.Start(d.Mgmt) },
		Finished: func(r batch.Result[workflow.CollectResult]) {
			progress.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded)
		},
	}
	results, err := workflow.Collect(cmd.Context(), targets, st.Root(), workers, events, fetch)
	progress.Close()
	if writeErr := progress.Err(); writeErr != nil {
		return writeErr
	}
	if err != nil && len(results) == 0 {
		return err
	}
	return errors.Join(err, reportCollection(cmd, e, st.Root(), results))
}

func reportCollection(cmd *cobra.Command, e env, path string, results []workflow.CollectResult) error {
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
		if err := writeJSON(cmd, map[string]any{"path": path, "devices": results, "failed": failed}); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(e.stdout, "采集完成：%d 台成功，%d 台失败；命令 %d 条成功，%d 条被拒，快照目录 %s\n", len(results)-failed, failed, succeededCommands, rejectedCommands, path); err != nil {
			return err
		}
	}
	if failed > 0 {
		return exit(ExitIncomplete, "")
	}
	return nil
}

func collectTargets(intentPath string, hosts []string) ([]nd.Device, error) {
	var addresses []netip.Addr
	for _, h := range hosts {
		a, err := netip.ParseAddr(h)
		if err != nil {
			return nil, fmt.Errorf("%w: 管理地址 %q 无效", ncli.ErrUsage, h)
		}
		addresses = append(addresses, a)
	}
	in, err := bootstrap.ReadIntent(intentPath)
	if err != nil {
		return nil, err
	}
	if in != nil {
		for _, r := range in.Regions {
			for _, s := range r.Switches {
				addresses = append(addresses, s.Mgmt.Addr)
			}
		}
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: 请用 --intent 或 --host 指定交换机", ncli.ErrUsage)
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	var out []nd.Device
	for _, addr := range slices.Compact(addresses) {
		out = append(out, bootstrap.Switch(addr))
	}
	return out, nil
}

type fleetFlags struct {
	snapshot string
	intent   string
	bits     int
}

func (f *fleetFlags) bind(c *cobra.Command, needIntent bool) {
	c.Flags().StringVar(&f.snapshot, "snapshot", "", "设备环境中的快照 ID")
	c.Flags().StringVar(&f.intent, "intent", "", "意图文件")
	c.Flags().IntVar(&f.bits, "subnet-bits", 24, "无意图时按管理地址前缀长度划分区域")
	_ = c.MarkFlagRequired("snapshot")
	if needIntent {
		_ = c.MarkFlagRequired("intent")
	}
}

// load reads the snapshot; dims limits parsing (nil reads everything).
func (f *fleetFlags) load(cmd *cobra.Command, dims []evidence.Dimension) (*workflow.Fleet, error) {
	in, err := bootstrap.ReadIntent(f.intent)
	if err != nil {
		return nil, err
	}
	opt := workflow.LoadOptions{SubnetBits: f.bits, Dimensions: dims}
	if cmd.Flags().Changed("select") || cmd.Flags().Changed("exclude") {
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return nil, err
		}
		opt.Selector = &sel
	}
	return workflow.LoadSnapshot(cmd.Context(), f.snapshot, in, opt)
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
func (f *fleetReadFlags) query(e env, dims []evidence.Dimension, render func(*cobra.Command, []string, *workflow.Fleet) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		if f.snapshot != "" && !f.read.Live {
			fleet, err := f.load(cmd, dims)
			if err != nil {
				return err
			}
			return render(cmd, args, fleet)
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
func (f *fleetReadFlags) loadPrevious(cmd *cobra.Command, path string) (*workflow.Fleet, error) {
	flags := f.fleetFlags
	flags.snapshot = path
	return flags.load(cmd, nil)
}

func newCheck(e env) *cobra.Command { return checkCommand(e, false) }

func checkCommand(e env, fixed bool) *cobra.Command {
	var ff fleetReadFlags
	var basePath, prevPath, policyPath, region, only, minSeverity string
	var verbose, asJSON bool
	c := &cobra.Command{
		Use:   "check",
		Short: "检查配置关系、运行状态、一致性，以及与意图/基线的偏差",
		RunE: ff.query(e, nil, func(cmd *cobra.Command, _ []string, fleet *workflow.Fleet) error {
			var err error
			req := workflow.CheckRequest{Fleet: fleet, Region: region}
			if req.Baseline, err = bootstrap.ReadBaseline(basePath); err != nil {
				return err
			}
			if req.Policy, err = bootstrap.ReadPolicy(policyPath); err != nil {
				return err
			}
			if prevPath != "" {
				if req.Previous, err = ff.loadPrevious(cmd, prevPath); err != nil {
					return err
				}
			}
			if only != "" && region == "" {
				if sw, err := fleet.Switch(only); err == nil {
					req.Region = sw.Region
				}
			}
			rep, err := workflow.Check(cmd.Context(), req)
			if err != nil {
				return err
			}
			if rep, err = filterCheck(rep, fleet, only, minSeverity); err != nil {
				return err
			}
			if asJSON {
				err = ncli.WriteCommandResult(cmd, rep, fleet.Freshness)
			} else {
				err = report.Check(e.stdout, rep, report.CheckOptions{Verbose: verbose})
			}
			if err != nil {
				return err
			}
			return checkExit(rep)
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
	c.Flags().StringVar(&minSeverity, "severity", "", "只看不低于该级别的发现：critical、high、medium、low、info")
	c.Flags().BoolVarP(&verbose, "verbose", "v", false, "列出全部发现")
	completeSwitches(e, c, "switch")
	completeRegions(e, c, "region")
	_ = c.RegisterFlagCompletionFunc("severity", cobra.FixedCompletions([]cobra.Completion{"critical", "high", "medium", "low", "info"}, cobra.ShellCompDirectiveNoFileComp))
	c.Flags().BoolVar(&asJSON, "json", false, "输出 JSON")
	return c
}

func checkExit(rep check.Report) error {
	switch {
	case rep.Incomplete():
		return exit(ExitIncomplete, "")
	case len(rep.Findings()) > 0:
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
	if path == "" || path == "-" {
		if jsonRequested(cmd) {
			return exit(ExitError, "请用 --output FILE 保存原生文件，stdout 将返回 JSON 回执")
		}
		_, err := cmd.OutOrStdout().Write(body)
		return err
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return exit(ExitIncomplete, "%s", err)
	}
	if jsonRequested(cmd) {
		return writeJSON(cmd, map[string]any{"path": path, "bytes": len(body)})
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
			fleet, err := ff.load(cmd, workflow.ConfigOnly())
			if err != nil {
				return err
			}
			body, err := baseline.Encode(workflow.DeriveBaseline(fleet))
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
			fleet, err := ff.load(cmd, workflow.ConfigOnly())
			if err != nil {
				return err
			}
			in, conflicts := workflow.Adopt(fleet)
			body, err := fabric.EncodeIntent(in)
			if err != nil {
				return err
			}
			if err := writeOutput(cmd, output, body); err != nil {
				return err
			}
			out := e.stdout
			if jsonRequested(cmd) || output == "" || output == "-" {
				out = e.stderr
			}
			if err := report.Conflicts(out, conflicts); err != nil {
				return err
			}
			if verr := in.Validate(); verr != nil {
				return exit(ExitFindings, "草稿未通过校验，请先修正：%v", verr)
			}
			return nil
		},
	}
	ff.bind(c, false)
	c.Flags().StringVarP(&output, "output", "o", "-", "意图草稿输出文件")
	return c
}

func newPlan(e env, plans *string) *cobra.Command {
	var ff fleetFlags
	var basePath, region string
	var switches []string
	var prune, save bool
	var strategy rollout.Strategy
	var rf recordFlags
	c := &cobra.Command{
		Use: "plan", Args: cobra.NoArgs,
		Short: "按意图（与基线）生成经过闭环验证的分批变更计划",
		RunE: func(cmd *cobra.Command, _ []string) error {
			fleet, err := ff.load(cmd, workflow.AssignmentDimensions())
			if err != nil {
				return err
			}
			base, err := bootstrap.ReadBaseline(basePath)
			if err != nil {
				return err
			}
			now := time.Now()
			rec, err := rf.record(e, now)
			if err != nil {
				return err
			}
			b, err := workflow.Plan(workflow.PlanRequest{
				Fleet: fleet, Snapshot: snapshotDigest(ff.snapshot), Baseline: base, Region: region, Switches: switches,
				Prune: prune, Save: save, Strategy: strategy, Now: now, Change: rec,
			})
			if err != nil {
				return err
			}
			machine := jsonRequested(cmd)
			if !machine {
				printBundle(e, b)
			}
			if len(b.Items) == 0 {
				if machine {
					return writeJSON(cmd, map[string]any{"plan": b, "path": ""})
				}
				return nil
			}
			st, err := store.Open(filepath.Join(*plans, b.ID))
			if err != nil {
				return err
			}
			if err := workflow.WriteBundle(cmd.Context(), st, b); err != nil {
				return err
			}
			if machine {
				return writeJSON(cmd, map[string]any{"plan": reviewBundle(b), "path": st.Root()})
			}
			_, _ = fmt.Fprintf(e.stdout, "\n计划 %s 已写入 %s\n下发：fabric change apply %s --confirm %s\n", b.ID, st.Root(), b.ID, b.ID)
			return nil
		},
	}
	ff.bind(c, true)
	c.Flags().StringVar(&basePath, "baseline", "", "基线文件（同时纠正基线偏差）")
	c.Flags().StringVar(&region, "region", "", "只规划一个区域")
	c.Flags().StringSliceVar(&switches, "switch", nil, "只规划这些交换机，可重复")
	c.Flags().BoolVar(&save, "save", false, "验证成功后保存启动配置")
	c.Flags().BoolVar(&prune, "prune", false, "删除意图中未声明的 fabric 对象（VNI 映射、L3VNI VRF、anycast SVI 等）")
	c.Flags().IntVar(&strategy.WaveSize, "wave-size", 4, "每批 leaf 数量上限")
	c.Flags().BoolVar(&strategy.NoCanary, "no-canary", false, "不单独先变更一台金丝雀 leaf")
	rf.bind(c)
	return c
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
func reviewBundle(b *workflow.Bundle) any {
	type reviewed struct {
		*workflow.Bundle
		Steps []change.Envelope `json:"steps"`
	}
	r := reviewed{Bundle: b}
	for _, it := range b.Items {
		e, _ := it.Plan.Envelope()
		r.Steps = append(r.Steps, e)
	}
	return r
}

func printBundle(e env, b *workflow.Bundle) {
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
func filterCheck(rep check.Report, fleet *workflow.Fleet, only, minSeverity string) (check.Report, error) {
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
			if only != "" && !(switchLevel && name == key) && !workflow.Names(f.Subject, only) {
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
