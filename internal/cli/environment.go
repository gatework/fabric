package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/netops/store/environment"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	ndinventory "github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/netops/term"

	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

func newCache(e env, group cachecmd.Factory) *cobra.Command {
	env := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	parent := group(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		name, _ := cmd.Flags().GetString("environment")
		explicit := ""
		if cmd.Flags().Changed("environment") {
			explicit = name
		}
		profile, err := env.ReadEnvironment(cmd.Context(), explicit, name)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		if profile == nil {
			return cachecmd.Scope{}, fmt.Errorf("%w: 请使用 --environment 指定设备环境", ncli.ErrUsage)
		}
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *profile, sel, func(d device.Device) bool { return d.Platform == nxos.Platform })
	})
	parent.PersistentFlags().String("environment", "", "设备清单与缓存所属环境")
	parent.PersistentFlags().StringArray("select", nil, "设备选择器，可重复")
	return parent
}

func environmentFleet(cmd *cobra.Command, e env, ff fleetFlags, read ncli.ReadOptions, dims []evidence.Dimension) (*inventory.Fleet, error) {
	ctx := cmd.Context()
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	profile, err := layout.ReadEnvironment(ctx, read.Environment, "")
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, fmt.Errorf("%w: 请指定 --snapshot 或设备环境", ncli.ErrUsage)
	}
	if file, _ := cmd.Flags().GetString("env-file"); file != "" {
		profile.EnvFile = file
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return nil, err
	}
	intent, err := bootstrap.ReadIntent(ff.intent)
	if err != nil {
		return nil, err
	}
	inv, err := ndinventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, err
	}
	var targets []device.Device
	if read.Mode() == cache.ModeLive && (cmd.Name() == "check" || cmd.Name() == "status") {
		region, _ := cmd.Flags().GetString("region")
		name, _ := cmd.Flags().GetString("switch")
		targets = inventory.ScopeInspection(inv.All(), intent, sel, region, name, ff.bits)
	} else {
		targets = nxosTargets(inv, sel)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	readDevice := bootstrap.EnvironmentReader(ctx, layout, *profile, inv, read.Mode(), dims)
	if read.Mode() == cache.ModeOffline {
		readDevice, err = storedFleetReader(ctx, layout, *profile, targets, dims, readDevice)
		if err != nil {
			return nil, err
		}
	}
	report, err := batch.Run(ctx, targets, batch.Options[inventory.Observation]{Task: readDevice})
	if err != nil {
		return nil, err
	}
	f := inventory.LiveFleet(ctx, intent, ff.bits, report.Results, cmd.Name() == "diff")
	f.SourceEnvironment = profile.Name
	for _, row := range report.Results {
		if row.State != batch.StateSucceeded {
			return f, exit(ExitIncomplete, "部分设备缺少所需证据")
		}
	}
	return f, nil
}

// reportFreshness shows the age of the actual fallback command, even if
// another dimension of the same device is older.
func reportFreshness(w io.Writer, rows []cache.Freshness) {
	for _, f := range rows {
		if f.Failure == "" && len(f.Stale) == 0 {
			continue
		}
		at := "未知"
		if !f.Oldest.IsZero() {
			at = f.Oldest.UTC().Format(time.RFC3339Nano)
		}
		_ = term.Printf(w, "%s 证据最早时间 %s，过期或缺失维度 %v", f.Device.Label(), at, f.Stale)
		if f.Failure != "" {
			_ = term.Printf(w, "，失败码 %s", string(f.Failure))
		}
		_ = term.Printf(w, "\n")
		if f.Receipt == nil {
			continue
		}
		for _, dim := range f.Receipt.Dimensions {
			for _, cmd := range dim.Commands {
				if cmd.Source == cache.SourceFallback {
					_ = term.Printf(w, "  %s 使用 %s 的已验证回执\n", cmd.Command, cmd.ObservedAt.UTC().Format(time.RFC3339Nano))
				}
			}
		}
	}
}

func collectEnvironment(cmd *cobra.Command, e env, env nboot.Env, p nboot.Environment, intent string, sel, hosts device.Selector, output string, workers int) error {
	if override, _ := cmd.Flags().GetString("env-file"); override != "" {
		p.EnvFile = override
	}
	inv, err := ndinventory.ReadFile(cmd.Context(), p.Inventory)
	if err != nil {
		return err
	}
	targets := nxosTargets(inv, sel)
	targets = slices.DeleteFunc(targets, func(d device.Device) bool { return !hosts.Match(d) })
	if intent != "" {
		members, err := collectTargets(intent, nil)
		if err != nil {
			return err
		}
		managed := make(map[netip.Addr]bool, len(members))
		for _, member := range members {
			managed[member.Mgmt] = true
		}
		targets = slices.DeleteFunc(targets, func(d device.Device) bool { return !managed[d.Mgmt] })
	} else if registered, _ := cmd.Flags().GetBool("configured-members"); registered {
		targets = nil
	}
	if dryRun, _ := cmd.Flags().GetBool("dry-run"); dryRun {
		return previewCollection(cmd, targets)
	}
	if len(targets) == 0 {
		return fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	// Strict live returns this attempt's original receipts, including failed commands.
	read := bootstrap.EnvironmentReader(cmd.Context(), env, p, inv, cache.ModeLive, nil, nxos.RawCaptures()...)
	e.environmentName = p.Name
	return collectBatch(cmd, e, targets, output, workers, func(ctx context.Context, d device.Device) (capture.Capture, error) {
		o, err := read(ctx, d)
		return o.Capture, err
	})
}

func nxosTargets(inv *device.Inventory, sel device.Selector) []device.Device {
	var targets []device.Device
	for _, d := range inv.Select(sel) {
		if d.Platform == nxos.Platform {
			targets = append(targets, d)
		}
	}
	return targets
}

func resolveSnapshots(ctx context.Context, cmd *cobra.Command, env nboot.Env, configured string, sets map[string]*snapshot.Set, operatorNetwork string) error {
	if cmd.Name() == "change" {
		planning, _ := cmd.Flags().GetBool("plan")
		if !planning || cmd.Flags().Changed("rollback-from") {
			return nil
		}
		for _, key := range []string{"snapshot", "intent"} {
			if value, _ := cmd.Flags().GetString(key); value == "" {
				return fmt.Errorf("%w: --plan 需要 --%s 或对应设置", ncli.ErrUsage, key)
			}
		}
	}
	name, _ := cmd.Flags().GetString("environment")
	for _, key := range []string{"snapshot", "previous", "from"} {
		f := cmd.Flags().Lookup(key)
		if f == nil || f.Value.String() == "" || key == "from" && cmd.Name() != "diff" {
			continue
		}
		if live, _ := cmd.Flags().GetBool("live"); live {
			if f.Changed {
				return fmt.Errorf("%w: --live 与固定快照冲突", ncli.ErrUsage)
			}
			continue
		}
		set, err := cachecmd.Pinned(ctx, env, name, configured, f.Value.String())
		if err != nil {
			return err
		}
		if operatorNetwork != "" && !fabricSet(set, operatorNetwork) {
			return ncli.ErrNoData
		}
		path := set.RuntimeDir()
		if set.Manifest.Kind == "configuration" {
			path = set.ConfigDir()
		}
		sets[path] = set
		if err := f.Value.Set(path); err != nil {
			return err
		}
	}
	return nil
}

// indexSavedPlan records only a published, reviewable plan. The authorized
// operator can rebuild a missing index without repeating an intent change.
func (e env) indexSavedPlan(cmd *cobra.Command, plan string) error {
	name, _ := cmd.Flags().GetString("environment")
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	e.environmentName = cmp.Or(e.operatorNetwork, name, layout.EnvironmentName(nil))
	if err := e.indexChange(cmd.Context(), plan, "", ""); err != nil {
		route := []string{"fabric", "change", "--show", plan, "--repair-index", "--environment", e.environmentName}
		// Persist the original flag. Passing the resolved store path as a new
		// root would add the runtime version twice on recovery.
		for _, name := range []string{"plans", "output"} {
			if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
				route = append(route, "--plans", f.Value.String())
				break
			}
		}
		if f := cmd.Flags().Lookup("settings"); f != nil && f.Changed {
			route = append(route, "--settings", f.Value.String())
		}
		if jsonRequested(cmd) {
			if writeErr := writeJSON(cmd, map[string]any{"saved": true, "indexed": false, "plan_id": plan, "code": "plan_index_pending", "repair_route": route}); writeErr != nil {
				return writeErr
			}
		}
		return fmt.Errorf("已保存计划 %s，登记索引失败；使用 %q 恢复：%w", plan, route, err)
	}
	return nil
}

func (e env) indexChange(ctx context.Context, plan, attempt, state string) error {
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	return environment.IndexChange(ctx, layout.DataRoot(), cmp.Or(e.environmentName, layout.EnvironmentName(nil)), "fabric", plan, attempt, state)
}
