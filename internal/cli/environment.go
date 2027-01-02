package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/fabric/internal/app"

	"github.com/gatework/netops/v2/store/environment"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	ndinventory "github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"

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
	intent, err := bootstrap.ReadIntent(cmd.Context(), ff.intent)
	if err != nil {
		return nil, err
	}
	scope, err := topologyScope(cmd, intent)
	if err != nil {
		return nil, err
	}
	q := app.ReadRequest{Scope: scope, Intent: intent, Mode: read.Mode(), Selector: sel, Dimensions: dims, Bits: ff.bits, Compare: cmd.Name() == "diff"}
	if scope == nil {
		q.Region, q.Switch, q.SecondRegion = inspectionScope(cmd)
	}
	q.Collection, _ = cmd.Flags().GetString("collection")
	f, err := app.ReadEnvironment(ctx, layout, profile, q)
	if errors.Is(err, app.ErrPartial) {
		return f, incompleteResult("evidence_incomplete", "部分设备缺少所需证据")
	}
	return f, err
}

// reportFreshness shows the age of the actual fallback command, even if
// another dimension of the same device is older.
func reportFreshness(w io.Writer, rows []cache.Freshness) {
	for _, f := range rows {
		if !needsFreshnessWarning(f) {
			continue
		}
		at := "未知"
		if !f.Oldest.IsZero() {
			at = f.Oldest.UTC().Format(time.RFC3339Nano)
		}
		_ = term.Printf(w, "%s 证据最早时间 %s", f.Device.Label(), at)
		if len(f.Stale) > 0 {
			_ = term.Printf(w, "，过期或缺失维度 %v", f.Stale)
		}
		if f.Receipt != nil && inventory.DegradedReceipt(f.Receipt) {
			_ = term.Printf(w, "，来源 %s，身份 %s", f.Receipt.Source, term.Dash(string(f.Receipt.Identity)))
		}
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

func collectEnvironment(cmd *cobra.Command, e env, env nboot.Env, p nboot.Environment, intent string, sel, hosts device.Selector, output string) error {
	for _, flag := range []string{"port", "known-hosts", "host-key-policy", "login-timeout", "command-timeout", "env-file"} {
		if cmd.Flags().Changed(flag) {
			return fmt.Errorf("%w: --%s 与环境清单冲突", ncli.ErrUsage, flag)
		}
	}
	inv, err := ndinventory.ReadFile(cmd.Context(), p.Inventory)
	if err != nil {
		return err
	}
	targets := nxosTargets(inv, sel)
	targets = slices.DeleteFunc(targets, func(d device.Device) bool { return !hosts.Match(d) })
	if intent != "" {
		members, err := collectTargets(cmd.Context(), intent, nil)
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
		return previewCollection(cmd, targets, e.collectionPlan)
	}
	if len(targets) == 0 {
		return fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	if err := authorizeCollection(cmd.Context(), targets); err != nil {
		return err
	}
	e.collectionPlan = e.collectionPlan.forTargets(len(targets))
	workers := e.collectionPlan.Parallel
	ctx, finish, err := nboot.BeginRefresh(cmd.Context(), &p, "fabric", min(workers, len(targets)), e.collectionPlan.reuseAge > 0)
	if err != nil {
		return err
	}
	defer finish()
	cmd.SetContext(ctx)
	// Strict live returns this attempt's original receipts, including failed commands.
	read := bootstrap.EnvironmentReader(cmd.Context(), env, p, inv, cache.ModeLive, e.collectionPlan.Dimensions, e.collectionPlan.Optional...)
	e.environmentName = p.Name
	return collectBatch(cmd, e, targets, output, workers, read)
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
		// Suggestions must retain the public ID, never the private runtime path.
		if err := cmd.Flags().SetAnnotation(key, "gatework.dev/snapshot-id", []string{set.ID}); err != nil {
			return err
		}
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
	name := cmp.Or(e.environmentName, layout.EnvironmentName(nil))
	return environment.IndexChange(ctx, layout.DatabaseTarget(name), name, "fabric", plan, attempt, state)
}

// Keep diagnostics separate from data. A machine result carries its own
// per-device receipts, including partial results from fixed snapshots.
func fleetFreshness(cmd *cobra.Command, w io.Writer, rows []cache.Freshness) {
	if jsonRequested(cmd) {
		return
	}
	hint := "--json"
	for _, name := range []string{"detail", "verbose"} {
		if cmd.Flags().Lookup(name) == nil {
			continue
		}
		if enabled, _ := cmd.Flags().GetBool(name); enabled {
			reportFreshness(w, rows)
			return
		}
		hint = "--" + name
		break
	}
	var oldest time.Time
	var affected, fallback int
	for _, row := range rows {
		if !needsFreshnessWarning(row) {
			continue
		}
		affected++
		if row.Receipt != nil && row.Receipt.Source == cache.SourceFallback {
			fallback++
		}
		if !row.Oldest.IsZero() && (oldest.IsZero() || row.Oldest.Before(oldest)) {
			oldest = row.Oldest
		}
	}
	if affected == 0 {
		return
	}
	at := "未知"
	if !oldest.IsZero() {
		at = oldest.UTC().Format(time.RFC3339)
	}
	extra := ""
	if fallback > 0 {
		extra = fmt.Sprintf("，其中 %d 台使用历史回执", fallback)
	}
	_ = term.Printf(w, "⚠ %d/%d 台证据过期、缺失或未核实%s，最早 %s。使用 %s 查看详情。\n", affected, len(rows), extra, at, hint)
}

func needsFreshnessWarning(f cache.Freshness) bool {
	return f.Failure != "" || len(f.Stale) > 0 || f.Receipt != nil && inventory.DegradedReceipt(f.Receipt)
}
