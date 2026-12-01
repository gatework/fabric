package cli

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	ncli "github.com/gatework/netops/cli"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/baseline"
	"github.com/gatework/fabric/check"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/report"
	"github.com/gatework/fabric/rollout"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/capture"
)

func jsonRequested(cmd *cobra.Command) bool {
	enabled, _ := cmd.Flags().GetBool("json")
	return enabled
}

func writeJSON(cmd *cobra.Command, v any) error {
	if o := observationOf(cmd); o != nil {
		return ncli.WriteCommandResult(cmd, v, o)
	}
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
				return exit(ExitIncomplete, "%s", err)
			}
			text, err := nxos.Body(cmd.Context(), capture.Output{Raw: string(body), Command: show})
			if err != nil {
				return exit(ExitIncomplete, "%s", err)
			}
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
			return fmt.Errorf("不支持的命令 %q", show)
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
	c.Flags().StringVar(&s.HostKeyPolicy, "host-key-policy", "strict", "主机密钥策略：strict、accept_new 或 replace")
	c.Flags().DurationVar(&s.LoginTimeout, "login-timeout", 30*time.Second, "登录超时")
	c.Flags().DurationVar(&s.CommandTimeout, "command-timeout", 120*time.Second, "单条命令超时")
}

func newCheck(e env) *cobra.Command {
	var source fleetFlags
	var basePath, prevPath, policyPath, region, only, minSeverity string
	var verbose, asJSON bool
	c := &cobra.Command{
		Use: "check", Args: cobra.NoArgs,
		Short: "按策略检查配置关系、意图一致性、基线偏差及运行约束",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			req := workflow.CheckRequest{Region: region}
			if req.Baseline, err = bootstrap.ReadBaseline(basePath); err != nil {
				return err
			}
			if req.Policy, err = bootstrap.ReadPolicy(policyPath); err != nil {
				return err
			}
			fleet, err := source.load(cmd, nil)
			if err != nil {
				return err
			}
			req.Fleet = fleet
			if prevPath != "" {
				sel, err := ncli.DeviceSelector(cmd)
				if err != nil {
					return err
				}
				if req.Previous, err = workflow.LoadSnapshot(cmd.Context(), prevPath, fleet.Intent, workflow.LoadOptions{SubnetBits: source.bits, Selector: sel}); err != nil {
					return exit(ExitIncomplete, "%s", err)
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
			if rep, err = filterCheck(rep, fleet, only, ""); err != nil {
				return err
			}
			view, err := filterCheck(rep, fleet, "", minSeverity)
			if err != nil {
				return err
			}
			if err = renderCheck(cmd, e, view, asJSON, verbose); err != nil {
				return err
			}
			return assessmentOutcome(cmd, rep.Incomplete() || (source.collection != nil && source.collection.Failed > 0), rep.Findings())
		},
	}
	source.bindQuery(c, e, false)
	severityFlag(c)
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

func renderCheck(cmd *cobra.Command, e env, rep check.Report, asJSON, verbose bool) error {
	if asJSON {
		return writeJSON(cmd, rep)
	}
	return report.Check(e.stdout, rep, report.CheckOptions{Verbose: verbose})
}

func writeOutput(cmd *cobra.Command, path string, body []byte) error {
	if path == "" || path == "-" {
		if jsonRequested(cmd) {
			return exit(ExitError, "请用 --output FILE 保存原生文件，stdout 将返回 JSON 回执")
		}
		if _, err := cmd.OutOrStdout().Write(body); err != nil {
			return exit(ExitIncomplete, "%s", err)
		}
		return nil
	}
	if _, err := disk.WriteFile(cmd.Context(), path, body); err != nil {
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
				return exit(ExitIncomplete, "草稿未通过校验，请先修正：%v", verr)
			}
			return nil
		},
	}
	ff.bind(c, false)
	c.Flags().StringVarP(&output, "output", "o", "-", "意图草稿输出文件")
	return c
}

func newPlan(e env) *cobra.Command {
	var ff fleetFlags
	var basePath, region, output, existing string
	var switches []string
	var prune bool
	var strategy rollout.Strategy
	var rf recordFlags
	c := &cobra.Command{
		Use:   "plan",
		Short: "按意图（与基线）生成经过闭环验证的分批变更计划",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if existing != "" {
				return previewPlan(cmd, e, existing)
			}
			if ff.intent == "" {
				return fmt.Errorf("生成计划需要 --intent，预览已有计划使用 --plan")
			}
			fleet, err := ff.load(cmd, workflow.ImpactDimensions())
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
				Fleet: fleet, Baseline: base, Region: region, Switches: switches,
				Prune: prune, Strategy: strategy, Now: now, Change: rec,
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
			st, err := store.NewBatch(output, time.Now())
			if err != nil {
				return err
			}
			if err := workflow.WriteBundle(cmd.Context(), st, b); err != nil {
				return err
			}
			if machine {
				return writeJSON(cmd, map[string]any{"plan": b, "path": st.Root()})
			}
			_, _ = fmt.Fprintf(e.stdout, "\n计划 %s 已写入 %s\n下发：fabric deploy apply --plan %s --confirm %s\n", b.ID, st.Root(), st.Root(), b.ID)
			return nil
		},
	}
	ff.bind(c, false)
	c.Flags().StringVar(&existing, "plan", "", "预览已生成的计划目录")
	c.Flags().StringVar(&basePath, "baseline", "", "基线文件（同时纠正基线偏差）")
	c.Flags().StringVar(&region, "region", "", "只规划一个区域")
	c.Flags().StringSliceVar(&switches, "switch", nil, "只规划这些交换机，可重复")
	c.Flags().BoolVar(&prune, "prune", false, "删除意图中未声明的 fabric 对象（VNI 映射、L3VNI VRF、anycast SVI 等）")
	c.Flags().IntVar(&strategy.WaveSize, "wave-size", 4, "每批 leaf 数量上限")
	c.Flags().BoolVar(&strategy.NoCanary, "no-canary", false, "不单独先变更一台金丝雀 leaf")
	c.Flags().StringVarP(&output, "output", "o", "plans", "计划根目录")
	rf.bind(c)
	return c
}

func previewPlan(cmd *cobra.Command, e env, existing string) error {
	b, err := workflow.ReadBundle(existing)
	if err != nil {
		return err
	}
	if jsonRequested(cmd) {
		return writeJSON(cmd, map[string]any{"plan": b, "path": existing})
	}
	printBundle(e, b)
	_, err = fmt.Fprintf(e.stdout, "预览模式，执行使用 fabric deploy apply --plan %s --confirm %s\n", existing, b.ID)
	return err
}

func printBundle(e env, b *workflow.Bundle) {
	w := e.stdout
	_, _ = fmt.Fprintf(w, "规划结果：%d 台需要变更，%d 台已符合，%d 台拒绝\n", len(b.Items), b.Unchanged, len(b.Refused))
	if len(b.Items) > 0 {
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
