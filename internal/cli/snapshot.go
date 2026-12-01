package cli

import (
	"fmt"

	ncli "github.com/gatework/netops/cli"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

func newSnapshot(e env) *cobra.Command {
	parent := &cobra.Command{Use: "snapshot", Short: "管理已采集的设备快照"}
	var output string
	imp := &cobra.Command{Use: "import 目录", Short: "将 NX-OS 配置备份或逐设备命令回显导入新快照", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		src := args[0]
		command, err := (nxos.Profile{}).Command(device.DimConfig)
		if err != nil {
			return err
		}
		path, err := snapshot.Import(cmd.Context(), src, output, command, nxos.IsBackupConfig)
		if err != nil {
			return exit(ExitIncomplete, "%s", err)
		}
		b, err := snapshot.ReadBatch(cmd.Context(), path)
		if err != nil {
			return exit(ExitIncomplete, "%s", err)
		}
		if machine, _ := cmd.Flags().GetBool("json"); machine {
			err = ncli.WriteCommandResult(cmd, b, nil)
		} else {
			_, err = fmt.Fprintln(e.stdout, path)
			if b.Failed > 0 {
				fmt.Fprintf(e.stderr, "%d 个备份目标不可用，详见 fabric collection status --snapshot %s\n", b.Failed, path)
			}
		}
		if err != nil {
			return err
		}
		return outcome(b.Failed > 0, false)
	}}
	imp.Flags().StringVar(&output, "collection-dir", "", "保存导入结果的采集根目录")
	parent.AddCommand(imp)
	return parent
}
