package cli

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/spf13/cobra"

	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/capture"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	shared "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
)

type environmentSwitch struct {
	configs *ncboot.Configurations
	device  ndevice.Device
}

func (s environmentSwitch) Collect(ctx context.Context) (capture.Capture, error) {
	return netconnector.CollectEnvironment(ctx, s.configs, s.device)
}

func environmentTargets(cmd *cobra.Command, env nboot.Env, profile nboot.Environment) ([]ndevice.Device, func(netip.Addr) workflow.Collector, error) {
	if override, _ := cmd.Flags().GetString("env-file"); override != "" {
		profile.EnvFile = override
	}
	sel, err := ncli.DeviceSelector(cmd)
	if err != nil {
		return nil, nil, err
	}
	configs, err := ncboot.OpenConfigurations(cmd.Context(), env, profile)
	if err != nil {
		return nil, nil, err
	}
	targets := nxosTargets(configs.Inventory.Select(sel))
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	return targets, func(addr netip.Addr) workflow.Collector {
		d, _ := configs.Inventory.ByAddr(addr)
		return environmentSwitch{configs: configs, device: d}
	}, nil
}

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
		sel, err := ncli.DeviceSelector(cmd)
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *profile, sel, func(d ndevice.Device) bool { return d.Platform == nxos.Platform })
	})
	parent.PersistentFlags().String("environment", "", "设备清单与缓存所属环境")
	parent.PersistentFlags().StringArray("select", nil, "设备选择器，可重复")
	return parent
}

// storedEnvironment opens only the inventory and its saved runtime evidence.
func storedEnvironment(ctx context.Context, layout nboot.Env, name string, in *fabric.Intent, opt workflow.LoadOptions) (*workflow.Fleet, error) {
	profile, err := layout.ReadEnvironment(ctx, name, "")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ncli.ErrUsage, err)
	}
	if profile == nil {
		return nil, fmt.Errorf("%w: 没有找到设备环境 %q", ncli.ErrUsage, name)
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ncli.ErrUsage, err)
	}
	targets := nxosTargets(inv.All())
	return workflow.LoadSavedFleet(ctx, in, opt, profile.CacheDir, targets, shared.NewFleet(profile.CacheDir, inv))
}

func nxosTargets(devices []ndevice.Device) []ndevice.Device {
	var targets []ndevice.Device
	for _, d := range devices {
		if d.Platform == nxos.Platform {
			targets = append(targets, d)
		}
	}
	return targets
}
