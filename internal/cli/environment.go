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
	ndevice "github.com/gatework/netops/device"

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
	var targets []ndevice.Device
	for _, d := range configs.Inventory.Select(sel) {
		if d.Platform == nxos.Platform {
			targets = append(targets, d)
		}
	}
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("所选环境没有匹配的 NX-OS 设备")
	}
	return targets, func(addr netip.Addr) workflow.Collector {
		d, _ := configs.Inventory.ByAddr(addr)
		return environmentSwitch{configs: configs, device: d}
	}, nil
}
