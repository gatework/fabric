package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/inventory"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"

	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
)

func newCache(e env) *cobra.Command {
	env := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	parent := cachecmd.Command(func(cmd *cobra.Command) (cachecmd.Scope, error) {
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
			return cachecmd.Scope{}, fmt.Errorf("请使用 --environment 指定设备环境")
		}
		exprs, _ := cmd.Flags().GetStringArray("select")
		sel, err := device.ParseSelector(exprs...)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *profile, sel, func(d device.Device) bool { return d.Platform == nxos.Platform })
	})
	parent.PersistentFlags().String("environment", "", "设备清单与缓存所属环境")
	parent.PersistentFlags().StringArray("select", nil, "设备选择器，可重复")
	return parent
}

func environmentFleet(cmd *cobra.Command, e env, ff fleetFlags, read ncli.ReadOptions) (*workflow.Fleet, error) {
	ctx := cmd.Context()
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	profile, err := layout.ReadEnvironment(ctx, read.Environment, "")
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, fmt.Errorf("请指定 --snapshot 或设备环境")
	}
	if file, _ := cmd.Flags().GetString("env-file"); file != "" {
		profile.EnvFile = file
	}
	exprs, _ := cmd.Flags().GetStringArray("select")
	sel, err := device.ParseSelector(exprs...)
	if err != nil {
		return nil, err
	}
	intent, err := bootstrap.ReadIntent(ff.intent)
	if err != nil {
		return nil, err
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, err
	}
	targets := nxosTargets(inv, sel)
	if len(targets) == 0 {
		return nil, fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	raw := snapshot.NewFleet(profile.CacheDir, inv)
	open := sync.OnceValues(func() (*ncboot.Configurations, error) { return ncboot.OpenConfigurations(ctx, layout, *profile) })
	report, err := batch.Run(ctx, targets, batch.Options[workflow.Observation]{Task: func(ctx context.Context, d device.Device) (workflow.Observation, error) {
		return observeSwitch(ctx, d, read, raw, profile, open)
	}})
	if err != nil {
		return nil, err
	}
	f := workflow.LiveFleet(ctx, intent, ff.bits, report.Results)
	for _, row := range report.Results {
		if row.State != batch.StateSucceeded {
			return f, exit(ExitIncomplete, "部分设备缺少所需证据")
		}
	}
	return f, nil
}

func observeSwitch(ctx context.Context, d device.Device, read ncli.ReadOptions, raw *snapshot.Fleet, profile *nboot.Environment, open func() (*ncboot.Configurations, error)) (workflow.Observation, error) {
	fetch := func() (workflow.Observation, error) {
		cfg, err := open()
		if err != nil {
			return workflow.Observation{}, err
		}
		c, err := netconnector.CollectEnvironment(ctx, cfg, d)
		return workflow.Observation{Capture: c, Refreshed: err == nil}, err
	}
	if read.Live {
		return fetch()
	}
	load := func() (workflow.Observation, bool, error) {
		c, ok, err := raw.Load(ctx, d.Mgmt)
		if err != nil || !ok {
			return workflow.Observation{}, false, err
		}
		return workflow.Observation{Capture: c}, netconnector.Reusable(ctx, c, *profile), nil
	}
	o, fresh, err := load()
	if err != nil {
		return o, err
	}
	if read.Offline {
		if o.Capture.Empty() {
			return o, fmt.Errorf("设备 %s 缺少运行快照", d.Label())
		}
		return o, nil
	}
	if fresh {
		return o, nil
	}
	lock, err := raw.LockRefresh(ctx, d.Mgmt)
	if err != nil {
		return o, err
	}
	defer lock.Close()
	if o, fresh, err = load(); err != nil || fresh {
		return o, err
	}
	return fetch()
}

func collectEnvironment(cmd *cobra.Command, e env, env nboot.Env, p nboot.Environment, selectors []string, output string, workers int) error {
	sel, err := device.ParseSelector(selectors...)
	if err != nil {
		return err
	}
	if override, _ := cmd.Flags().GetString("env-file"); override != "" {
		p.EnvFile = override
	}
	configs, err := ncboot.OpenConfigurations(cmd.Context(), env, p)
	if err != nil {
		return err
	}
	targets := nxosTargets(configs.Inventory, sel)
	if len(targets) == 0 {
		return fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	st, err := store.NewBatch(output, time.Now())
	if err != nil {
		return err
	}
	report, err := batch.Run(cmd.Context(), targets, batch.Options[int]{Workers: workers, Task: func(ctx context.Context, d device.Device) (int, error) {
		c, err := netconnector.CollectEnvironment(ctx, configs, d)
		if !c.Empty() {
			if writeErr := snapshot.WriteDir(ctx, filepath.Join(st.Root(), d.Mgmt.String()), c); writeErr != nil {
				return 0, errors.Join(err, writeErr)
			}
		}
		return len(c.Outputs), err
	}})
	if err != nil {
		return err
	}
	results := make([]workflow.CollectResult, 0, len(report.Results))
	for _, r := range report.Results {
		row := workflow.CollectResult{Mgmt: r.Device.Mgmt.String(), Commands: r.Value}
		if r.State != batch.StateSucceeded {
			row.Error = string(r.State)
			if len(r.Codes) > 0 {
				row.Error = string(r.Codes[0])
			}
		}
		results = append(results, row)
	}
	return reportCollection(cmd, e, st.Root(), results)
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
