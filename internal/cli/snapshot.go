package cli

import (
	"errors"
	"fmt"

	ncli "github.com/gatework/netops/cli"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

func newSnapshot(e env) *cobra.Command {
	parent := &cobra.Command{Use: "snapshot", Short: "管理离线快照"}
	var src, output string
	imp := &cobra.Command{Use: "import [备份目录]", Short: "将备份目录中的 NX-OS 配置导入新快照", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			if cmd.Flags().Changed("backup-dir") {
				return errors.New("请仅指定一个备份目录")
			}
			src = args[0]
		}
		if src == "" {
			return errors.New("请指定备份目录")
		}
		command, err := (nxos.Profile{}).Command(device.DimConfig)
		if err != nil {
			return err
		}
		path, err := snapshot.ImportBackups(cmd.Context(), src, output, command, nxos.IsBackupConfig)
		if err != nil {
			return err
		}
		if machine, _ := cmd.Flags().GetBool("json"); machine {
			return ncli.WriteResult(e.stdout, "fabric.snapshot.import.v1", map[string]string{"path": path}, nil)
		}
		_, err = fmt.Fprintln(e.stdout, path)
		return err
	}}
	imp.Flags().StringVar(&src, "backup-dir", "", "备份目录（<设备名>-<管理地址>.txt 或 <管理地址>.cfg）")
	imp.Flags().StringVar(&output, "output", "snapshots", "保存新快照的父目录")
	parent.AddCommand(imp)
	return parent
}
