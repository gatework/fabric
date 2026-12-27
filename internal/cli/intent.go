package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/disk"
)

func newIntent(e env) *cobra.Command {
	group := &cobra.Command{Use: "intent", Short: "意图文件迁移与保存恢复"}
	var path string
	migrate := &cobra.Command{Use: "migrate", Args: cobra.NoArgs, Short: "将 schema 1 意图转换为 schema 2 并输出到 stdout，保留原文件",
		RunE: func(cmd *cobra.Command, _ []string) error {
			body, sha, err := disk.ReadFile(cmd.Context(), path, 16<<20)
			if err != nil {
				return fmt.Errorf("read intent: %w", err)
			}
			in, err := fabric.MigrateIntent(body)
			if err != nil {
				return fmt.Errorf("%w: %w", ncli.ErrUsage, err)
			}
			if jsonRequested(cmd) {
				return writeJSON(cmd, map[string]any{"source_digest": evidence.Digest(sha), "intent": in})
			}
			out, err := fabric.EncodeIntent(in)
			if err != nil {
				return err
			}
			return writeOutput(cmd, "-", out)
		}}
	migrate.Flags().StringVar(&path, "file", "", "原始意图 YAML 文件")
	_ = migrate.MarkFlagRequired("file")
	group.AddCommand(migrate, newIntentRepair(e))
	return group
}
