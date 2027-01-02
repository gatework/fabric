package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	ncli "github.com/gatework/netops/v2/cli"
)

// Keep command paths stable for settings, machine output and the operation
// catalog. Only human help and suggested shell commands reflect the launcher.
func invocationName(cmd *cobra.Command) string {
	if cmd.Root().Annotations["gatework.dev/launcher"] == "netops" {
		return "netops fabric"
	}
	return "fabric"
}

func configureInvocation(root *cobra.Command) {
	if strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") != "netops" {
		return
	}
	if root.Annotations == nil {
		root.Annotations = map[string]string{}
	}
	root.Annotations["gatework.dev/launcher"] = "netops"
}

type severityFlag struct{ pflag.Value }

func (severityFlag) Type() string { return "string" }

// Bind aliases only on read tasks. Canonicalize before operand validation,
// since several validators capture scope before PersistentPreRunE runs.
func configureQueries(root *cobra.Command, e env) {
	for _, rootName := range []string{"evidence", "risk"} {
		if group, _, err := root.Find([]string{rootName}); err == nil && group != root {
			for _, cmd := range group.Commands() {
				bindArea(cmd, e, "region", "fabric")
			}
		}
	}
	for _, path := range []string{"status", "check", "backup", "capacity", "topology", "locate", "path", "peers", "gateway", "route", "collect route"} {
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil || cmd == root {
			continue
		}
		f := cmd.Flags()
		if v := f.Lookup("fail-on"); v != nil {
			v.Value = severityFlag{v.Value}
			ncli.SetChoices(v, "info", "low", "medium", "high", "critical")
		}
		if f.Lookup("switch") != nil {
			completeSwitches(e, cmd, "switch")
		}
		if path == "path" {
			bindArea(cmd, e, "src-region", "src-fabric")
			bindArea(cmd, e, "dst-region", "dst-fabric")
			bindCommonArea(cmd, e)
		} else if f.Lookup("region") != nil {
			bindArea(cmd, e, "region", "fabric")
		}
		switch path {
		case "locate", "peers", "gateway", "path":
			f.String("collection", "", "固定采集批次 ID，仅读取该批次的证据和已绑定意图")
			for _, key := range []string{"live", "snapshot", "intent"} {
				if f.Lookup(key) != nil {
					cmd.MarkFlagsMutuallyExclusive("collection", key)
				}
			}
		}
	}
}

func bindArea(cmd *cobra.Command, e env, canonical, alias string) {
	f := cmd.Flags()
	if f.Lookup(canonical) == nil {
		return
	}
	f.String(alias, "", "限定 Fabric，与 --"+canonical+" 同义")
	completeRegions(e, cmd, canonical)
	completeRegions(e, cmd, alias)
	prior := cmd.Args
	cmd.Args = func(c *cobra.Command, args []string) error {
		if f.Changed(alias) {
			a, _ := f.GetString(alias)
			b, _ := f.GetString(canonical)
			if strings.TrimSpace(a) == "" || f.Changed(canonical) && a != b {
				return fmt.Errorf("%w: --%s 与 --%s 应为同一非空区域", ncli.ErrUsage, alias, canonical)
			}
			if err := f.Set(canonical, a); err != nil {
				return err
			}
		}
		for _, name := range []string{canonical, "switch", "collection"} {
			if f.Changed(name) && strings.TrimSpace(f.Lookup(name).Value.String()) == "" {
				return fmt.Errorf("%w: --%s 不能为空", ncli.ErrUsage, name)
			}
		}
		if prior != nil {
			return prior(c, args)
		}
		return nil
	}
}

// Only an inspection with a region selector scopes the reader. For example,
// diff's switch flag is a presentation filter, not a collection selector.
func inspectionScope(c *cobra.Command) (region, name, other string) {
	src, _ := c.Flags().GetString("src-region")
	dst, _ := c.Flags().GetString("dst-region")
	if src != "" && dst != "" {
		return src, "", dst
	}
	if c.Flags().Lookup("region") != nil {
		region, _ = c.Flags().GetString("region")
		name, _ = c.Flags().GetString("switch")
	}
	return region, name, ""
}

// An explicit common area is shorthand for equal endpoint scopes. Fold it
// into the per-endpoint validators so contradictory aliases cannot widen it.
func bindCommonArea(cmd *cobra.Command, e env) {
	f := cmd.Flags()
	f.String("region", "", "源和目的均限定为同一区域")
	prior := cmd.Args
	cmd.Args = func(c *cobra.Command, args []string) error {
		if f.Changed("region") {
			area, _ := f.GetString("region")
			for _, name := range []string{"src-region", "dst-region"} {
				val, _ := f.GetString(name)
				if f.Changed(name) && val != area {
					return fmt.Errorf("%w: --region 与 --%s 冲突", ncli.ErrUsage, name)
				}
				if err := f.Set(name, area); err != nil {
					return err
				}
			}
		}
		return prior(c, args)
	}
	bindArea(cmd, e, "region", "fabric")
}

// Validate after configured defaults have satisfied their required flags.
// Only declared names may enter a machine diagnostic.
func requiredOptions(cmd *cobra.Command) error {
	if err := cmd.ValidateRequiredFlags(); err == nil {
		return nil
	}
	var missing []string
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		required := f.Annotations[cobra.BashCompOneRequiredFlag]
		if !f.Changed && len(required) > 0 && required[0] == "true" {
			missing = append(missing, "--"+f.Name)
		}
	})
	if len(missing) == 0 {
		return ncli.ErrUsage
	}
	hint := cmd.CommandPath() + " --help"
	for _, name := range missing {
		switch name {
		case "--snapshot", "--from":
			hint = invocationName(cmd) + " snapshot list"
		case "--collection-id":
			env, _ := cmd.Flags().GetString("environment")
			region, _ := cmd.Flags().GetString("region")
			hint = collectionHint(cmd, env, region)
		}
	}
	err := fmt.Errorf("%w，缺少 %s。查看可用选项  %s", ncli.ErrUsage, strings.Join(missing, "、"), hint)
	return ncli.WithIssue(err, strings.TrimPrefix(missing[0], "--"), "required")
}

func exactOperands(n int) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) == n {
			return nil
		}
		reason := "required"
		if len(args) > n {
			reason = "too_many"
		}
		return ncli.WithIssue(fmt.Errorf("%w，需要 %d 个位置参数，收到 %d 个。用法  %s", ncli.ErrUsage, n, len(args), strings.ReplaceAll(c.UseLine(), "[flags]", "[参数]")), "arguments", reason)
	}
}
