package cli

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/snapshot"
)

// OperatorCommands returns a fresh command tree for operation discovery.
func OperatorCommands() *cobra.Command {
	root := newRoot(env{})
	ncli.Configure(root)
	return root
}

// RunOperation executes a validated linked invocation with caller-owned output.
func RunOperation(ctx context.Context, args []string, out, errOut io.Writer) int {
	return RunOperatorEnvironment(ctx, "", args, out, errOut)
}

// RunOperatorEnvironment executes one operation with server-selected settings.
func RunOperatorEnvironment(ctx context.Context, network string, args []string, out, errOut io.Writer) int {
	home, _ := os.UserHomeDir()
	return run(ctx, args, env{operatorNetwork: network, stdin: strings.NewReader(""), stdout: out, stderr: errOut, lookup: os.LookupEnv, environ: nboot.Environ(os.Environ()), home: home})
}

// readbackDialer preserves standalone CLI credentials. A linked readback
// resolves its original plan targets against the currently bound inventory.
func (f *changeOptions) readbackDialer(ctx context.Context, e env, b *workflow.Bundle) (workflow.Dialer, error) {
	if e.operatorNetwork == "" {
		creds, err := e.credentials(ctx)
		if err != nil {
			return nil, err
		}
		return f.ssh.Dialer(creds)
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	p, err := layout.ReadEnvironment(ctx, e.operatorNetwork, "")
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errors.New("设备复核需要当前环境的设备清单")
	}
	inv, err := inventory.ReadFile(ctx, p.Inventory)
	if err != nil {
		return nil, err
	}
	return bootstrap.EnvironmentReadback(ctx, layout, *p, inv, b)
}

func (e env) showOperatorSettings(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	doc, err := layout.ReadSettings(ctx, "", false)
	if err != nil {
		return err
	}
	cfg, err := bootstrap.LoadOperatorSettings(ctx, e.environ, e.home, e.operatorNetwork)
	if err != nil {
		return err
	}
	if cfg.Path != doc.Path {
		doc = nboot.SettingsFile{}
	}
	p, err := layout.ReadEnvironment(ctx, e.operatorNetwork, "")
	if err != nil && !(e.operatorNetwork == "default" && errors.Is(err, fs.ErrNotExist)) {
		return err
	}
	return ncli.WriteCommandResult(cmd, settings.DescribeResolved(layout, doc, p, ""), nil)
}

// A cache is shared by the suite. A firewall or wireless capture in the
// same environment cannot supply Fabric observations.
func fabricSet(set *snapshot.Set, network string) bool {
	return set.Manifest.Environment == network && len(set.Manifest.Members) > 0 && !slices.ContainsFunc(set.Manifest.Members, func(m snapshot.Member) bool { return m.Device.Platform != nxos.Platform })
}

func (e env) bindSnapshotViews(group *cobra.Command) {
	layout := nboot.Env{App: "fabric", Environ: e.environ, Home: e.home}
	for _, child := range group.Commands() {
		run := child.RunE
		child.RunE = func(cmd *cobra.Command, args []string) error {
			profile, err := layout.ReadEnvironment(cmd.Context(), e.operatorNetwork, "")
			if err != nil {
				return err
			}
			if profile == nil {
				return ncli.ErrNoData
			}
			if cmd.Name() == "list" {
				return listFabricSets(cmd, profile)
			}
			set, err := snapshot.OpenSet(cmd.Context(), profile.CacheDir, args[0])
			if err != nil {
				return err
			}
			if !fabricSet(set, profile.Name) {
				return ncli.ErrNoData
			}
			return run(cmd, args)
		}
	}
}

func listFabricSets(cmd *cobra.Command, profile *nboot.Environment) error {
	ids, err := snapshot.SetIDs(profile.CacheDir)
	if err != nil {
		return err
	}
	visible := []string{}
	for _, id := range ids {
		set, err := snapshot.OpenSet(cmd.Context(), profile.CacheDir, id)
		if err != nil {
			return err
		}
		if fabricSet(set, profile.Name) {
			visible = append(visible, id)
		}
	}
	return ncli.WriteCommandResult(cmd, visible, nil)
}
