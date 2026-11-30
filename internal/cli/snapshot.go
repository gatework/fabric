package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

func newSnapshot(e env) *cobra.Command {
	parent := &cobra.Command{Use: "snapshot", Short: "管理离线快照"}
	var src, output string
	imp := &cobra.Command{Use: "import", Short: "将备份目录中的 NX-OS 配置导入新快照", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		command, err := (nxos.Profile{}).Command(device.DimConfig)
		if err != nil {
			return err
		}
		path, err := snapshot.ImportBackups(cmd.Context(), src, output, command, nxos.IsBackupConfig)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(e.stdout, path)
		return err
	}}
	imp.Flags().StringVar(&src, "backup-dir", "", "备份目录（<设备名>-<管理地址>.txt 或 <管理地址>.cfg）")
	imp.Flags().StringVar(&output, "output", "snapshots", "保存新快照的父目录")
	_ = imp.MarkFlagRequired("backup-dir")
	parent.AddCommand(imp)
	return parent
}
