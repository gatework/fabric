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
			err = errors.Join(err, snapshot.WriteDir(ctx, filepath.Join(st.Root(), d.Mgmt.String()), c))
		}
		return len(c.Outputs), err
	}})
	if err != nil {
		return err
	}
	summary := report.Summary()
	if jsonRequested(cmd) {
		err = writeJSON(cmd, map[string]any{"path": st.Root(), "devices": report.Results, "failed": summary.Counts[batch.StateFailed]})
	} else {
		_, err = fmt.Fprintf(e.stdout, "采集完成：%d 台成功，%d 台失败，快照目录 %s\n", summary.Counts[batch.StateSucceeded], summary.Counts[batch.StateFailed], st.Root())
	}
	if err != nil {
		return err
	}
	if summary.Counts[batch.StateFailed] > 0 {
		return exit(ExitIncomplete, "")
	}
	return nil
}
