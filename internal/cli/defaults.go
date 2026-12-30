package cli

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

// checkStorageFlags permits explicit exports but never redirects plans, journals
// or in-place edits of environment-owned intent to another location.
func checkStorageFlags(cmd *cobra.Command, layout nboot.Env) error {
	if !layout.Managed() {
		return nil
	}
	flags := cmd.Flags()
	editor := flags.Lookup("revision") != nil
	if flags.Changed("plans") || flags.Changed("journal") || editor && flags.Changed("output") {
		return fmt.Errorf("%w: 计划和执行记录目录由环境管理，请用 netops settings paths --module fabric 查看", nboot.ErrConfig)
	}
	if f := flags.Lookup("known-hosts"); f != nil {
		hosts, _ := flags.GetString("known-hosts")
		policy, _ := flags.GetString("host-key-policy")
		if hosts == "" && (f.Changed || policy == "replace") {
			return nboot.FieldError("known-hosts")
		}
		resolved, err := layout.ManagedKnownHosts(nboot.ResolvePath(hosts, ".", layout.Home))
		if err != nil {
			return err
		}
		if err := f.Value.Set(resolved); err != nil {
			return err
		}
	}
	if editor && flags.Changed("intent") {
		// A preview may use a staged draft. Saves and local receipt repair
		// are confined to the environment's configuration directory.
		save, _ := flags.GetBool("save")
		if save || flags.Lookup("save") == nil {
			intent, _ := flags.GetString("intent")
			return layout.CheckConfigPath(nboot.ResolvePath(intent, ".", layout.Home))
		}
	}
	return nil
}

type routeIntentKey struct{}

// Keep one managed profile from settings resolution through device selection.
func commandContext(ctx context.Context, cfg bootstrap.Config, skipDiscovery bool) context.Context {
	if cfg.Intent != "" {
		ctx = context.WithValue(ctx, routeIntentKey{}, cfg.Intent)
	}
	ctx = bootstrap.WithCredentialSettings(ctx, cfg.Path, skipDiscovery)
	if cfg.Profile != nil {
		ctx = context.WithValue(ctx, collectionProfileKey{}, cfg.Profile)
	}
	return ctx
}

// applyDefaults sets the configured files and directories as the defaults
// of flags the user did not set. A flag satisfied by the configuration is
// no longer required.
func applyDefaults(ctx context.Context, c *cobra.Command, cfg bootstrap.Config) error {
	shared, byCommand := cfg.Defaults()
	set := func(name, value string) error {
		f := c.Flags().Lookup(name)
		if f == nil {
			f = c.PersistentFlags().Lookup(name)
		}
		if c.Flags().Changed("collection") && (name == "snapshot" || name == "intent") {
			return nil
		}
		if f == nil || f.Changed || value == "" {
			return nil
		}
		if err := f.Value.Set(value); err != nil {
			return fmt.Errorf("%s --%s: %w", c.CommandPath(), name, err)
		}
		f.DefValue = value
		delete(f.Annotations, cobra.BashCompOneRequiredFlag)
		return nil
	}
	overrides := byCommand[c.CommandPath()]
	for name, value := range shared {
		if _, overridden := overrides[name]; !overridden {
			if err := set(name, value); err != nil {
				return err
			}
		}
	}
	for name, value := range overrides {
		if err := set(name, value); err != nil {
			return err
		}
	}
	// Managed collection limits need the original explicit flag value.
	if c.CommandPath() == "fabric collect" && cfg.Profile == nil {
		return setStandaloneParallel(ctx, c, cfg)
	}
	if c.Flags().Changed("output") {
		switch c.CommandPath() {
		case "fabric adopt", "fabric baseline derive", "fabric template", "fabric switch day0":
			return checkExportInputs(c, cfg)
		}
	}
	return nil
}

// An explicit export can replace an old artifact, never the selected input
// or the authoritative environment files. Check aliases and hard links too.
func checkExportInputs(cmd *cobra.Command, cfg bootstrap.Config) error {
	path, _ := cmd.Flags().GetString("output")
	if path == "" || path == "-" {
		return nil
	}
	target, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	intent, _ := cmd.Flags().GetString("intent")
	inputs := []string{cfg.Path, cfg.Baseline, cfg.Policy}
	for _, src := range []string{intent, cfg.Intent} {
		if src != "" {
			inputs = append(inputs, src, src+".bak")
		}
	}
	for _, src := range inputs {
		if src == "" {
			continue
		}
		if info, err := os.Stat(src); err == nil && os.SameFile(target, info) {
			return ncli.WithIssue(exit(ExitError, "--output 不能覆盖意图、备份、设置或基线，请选择独立的工件路径"), "output", "input_conflict")
		}
	}
	return nil
}

func setStandaloneParallel(ctx context.Context, c *cobra.Command, cfg bootstrap.Config) error {
	workers, err := c.Flags().GetInt("parallel")
	if err != nil {
		return err
	}
	if bootstrap.ValidateParallel(workers) == nil {
		source := "default"
		switch {
		case c.Flags().Changed("parallel"):
			source = "flag"
		case cfg.Parallel != 0:
			source = "settings"
		}
		if bounded := operator.LimitParallel(ctx, workers, cfg.Parallel); bounded < workers {
			workers, source = bounded, "limit"
		}
		if c.Annotations == nil {
			c.Annotations = make(map[string]string)
		}
		c.Annotations[parallelSource] = source
		return c.Flag("parallel").Value.Set(strconv.Itoa(workers))
	}
	return nil
}
