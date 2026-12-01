package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/netops/batch"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
)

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
	var targets []device.Device
	for _, d := range configs.Inventory.Select(sel) {
		if d.Platform == nxos.Platform {
			targets = append(targets, d)
		}
	}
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
