package cli

import (
	"context"
	"database/sql"
	"errors"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
)

func newReference(e env) *cobra.Command {
	root := &cobra.Command{Use: "reference", Short: "本机登记并启用已审核的基线和意图"}
	for _, verb := range []string{"register", "activate", "show", "list"} {
		var kind, version, file, digest string
		cmd := &cobra.Command{Use: verb, Args: cobra.NoArgs, Short: map[string]string{"register": "登记已审核文件，版本不可覆盖", "activate": "按登记摘要启用版本，仅影响后续采集", "show": "核对登记版本及摘要", "list": "列出已登记版本"}[verb]}
		ncli.SetResultSchema(cmd, "fabric.registry."+verb+".v1")
		if verb != "list" {
			cmd.Flags().StringVar(&kind, "kind", "", "baseline 或 intent")
			cmd.Flags().StringVar(&version, "version", "", "已审核版本号")
			_ = cmd.MarkFlagRequired("kind")
			_ = cmd.MarkFlagRequired("version")
		}
		if verb == "register" {
			cmd.Flags().StringVar(&file, "file", "", "已审核 YAML 文件")
			_ = cmd.MarkFlagRequired("file")
		}
		if verb == "activate" {
			cmd.Flags().StringVar(&digest, "digest", "", "登记回执中的内容摘要")
			_ = cmd.MarkFlagRequired("digest")
		}
		cmd.RunE = func(c *cobra.Command, _ []string) error {
			return runReference(c, e, verb, kind, version, file, digest)
		}
		root.AddCommand(cmd)
	}
	return root
}

func runReference(c *cobra.Command, e env, verb, kind, version, file, digest string) error {
	if e.linked {
		return ncli.ErrUsage
	}
	name, path, err := riskStore(c, e)
	if err != nil {
		return err
	}
	ctx := c.Context()
	var ref app.ReferenceInfo
	switch verb {
	case "register":
		body, _, readErr := disk.ReadFile(ctx, file, 16<<20)
		if readErr != nil {
			return readErr
		}
		ref, err = app.RegisterReference(ctx, path, name, kind, version, body)
	case "activate":
		ref, err = app.ActivateReference(ctx, path, name, kind, version, digest)
	default:
		refs, readErr := app.References(ctx, path, name, false)
		if readErr != nil {
			return readErr
		}
		if verb == "list" {
			if jsonRequested(c) {
				return writeJSON(c, refs)
			}
			printReferences(c.OutOrStdout(), refs)
			return nil
		}
		for _, v := range refs {
			if v.Kind == kind && v.Version == version {
				return referenceResult(c, v)
			}
		}
		return ncli.ErrNoData
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ncli.ErrNoData
	}
	if err != nil {
		return err
	}
	return referenceResult(c, ref)
}

func referenceResult(c *cobra.Command, ref app.ReferenceInfo) error {
	if jsonRequested(c) {
		return writeJSON(c, ref)
	}
	printReferences(c.OutOrStdout(), []app.ReferenceInfo{ref})
	return nil
}

func activeReferences(ctx context.Context, root, name string) ([]app.ReferenceInfo, error) {
	if root == "" {
		return nil, nil
	}
	path, err := environment.Path(root, name)
	if err != nil {
		return nil, err
	}
	return app.References(ctx, path, name, true)
}
