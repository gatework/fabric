package cli

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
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
	environ := nboot.Environ(os.Environ())
	if network != "default" && environ["GATEWORK_HOME"] != "" && environ["GATEWORK_ENVIRONMENT"] == "" {
		environ["GATEWORK_ENVIRONMENT"] = ncli.InvocationEnvironment(OperatorCommands, args, network)
	}
	return run(ctx, args, env{linked: true, operatorNetwork: network, stdin: strings.NewReader(""), stdout: out, stderr: errOut, lookup: os.LookupEnv, environ: environ, home: home})
}

// bindFleet adds write eligibility to an offline review. Missing ownership
// never prevents inspection or upgrades an unbound preview into a write.
func bindFleet(ctx context.Context, e env, f *fleet.Fleet, set *snapshot.Set) error {
	if f == nil || set == nil || f.SourceEnvironment == "" || set.Manifest.Environment != f.SourceEnvironment {
		return nil
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	profile, err := layout.ReadEnvironment(ctx, f.SourceEnvironment, "")
	if errors.Is(err, fs.ErrNotExist) || err == nil && (profile == nil || profile.Inventory == "") {
		return nil
	}
	if err != nil {
		return err
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f.Generation, err = bootstrap.InventoryGeneration(*profile, inv)
	if err != nil {
		return err
	}
	f.Owners = make(map[string]string, len(set.Manifest.Members))
	for _, m := range set.Manifest.Members {
		if d, ok := inv.ByAddr(m.Device.Mgmt); ok && bootstrap.SnapshotTarget(m, d) {
			f.Owners[d.Mgmt.String()] = profile.OwnerFor(d.ExecutionOwner)
		}
	}
	return nil
}

// Only a named, reviewed environment may supply a change session. The
// invocation origin (linked or local) does not select a credential source.
func (f *changeOptions) changeDialer(ctx context.Context, e env, b *review.Bundle) (deploy.Dialer, []device.Device, error) {
	if f.applyID != "" && b.ExecutionOwner != "cli" {
		return nil, nil, errExecutionOwner
	}
	profile, ds, err := e.changeInventory(ctx, b)
	if err != nil {
		return nil, nil, err
	}
	set, err := snapshot.OpenSetAt(ctx, profile.Storage().Snapshots, string(b.Snapshot))
	if err != nil {
		return nil, nil, err
	}
	for _, d := range ds {
		if err := set.VerifyMember(ctx, d.Mgmt); err != nil {
			return nil, nil, err
		}
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	dial, err := bootstrap.EnvironmentChangeDialer(ctx, layout, *profile, ds)
	return dial, ds, err
}

func (e env) reviewedDevices(ctx context.Context, b *review.Bundle) ([]device.Device, error) {
	_, ds, err := e.changeInventory(ctx, b)
	return ds, err
}

var errExecutionOwner = term.WithIssue(
	errors.New("设备执行方未绑定、冲突或不属于本地 CLI，请核对环境和设备清单并重新规划"),
	term.Issue{Code: "permission_denied", Reason: "execution_owner"},
)

func (e env) changeInventory(ctx context.Context, b *review.Bundle) (*nboot.Environment, []device.Device, error) {
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	name := cmp.Or(e.operatorNetwork, e.environmentName)
	if b.Environment == "" || name != "" && name != b.Environment || !b.Generation.Valid() || !b.Snapshot.Valid() || (b.ExecutionOwner != "cli" && b.ExecutionOwner != "motor") {
		return nil, nil, errExecutionOwner
	}
	profile, err := layout.ReadEnvironment(ctx, name, "")
	if err != nil {
		return nil, nil, err
	}
	if profile == nil || profile.Name != b.Environment || profile.Inventory == "" {
		return nil, nil, errExecutionOwner
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, nil, err
	}
	generation, err := bootstrap.InventoryGeneration(*profile, inv)
	if err != nil {
		return nil, nil, err
	}
	if generation != b.Generation {
		return nil, nil, term.WithIssue(errors.New("设备环境或清单已经改变，请重新规划"), term.Issue{Code: "permission_denied", Reason: "inventory_changed"})
	}
	ds, err := bootstrap.ReviewedDevices(ctx, *profile, inv, b)
	if err != nil {
		return nil, nil, err
	}
	if len(ds) == 0 {
		return nil, nil, errExecutionOwner
	}
	for _, d := range ds {
		if profile.OwnerFor(d.ExecutionOwner) != b.ExecutionOwner {
			return nil, nil, errExecutionOwner
		}
	}
	return profile, ds, nil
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
			set, err := snapshot.OpenSetAt(cmd.Context(), profile.Storage().Snapshots, args[0])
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
	ids, err := snapshot.SetIDsAt(profile.Storage().Snapshots)
	if err != nil {
		return err
	}
	visible := []string{}
	for _, id := range ids {
		set, err := snapshot.OpenSetAt(cmd.Context(), profile.Storage().Snapshots, id)
		if err != nil {
			return err
		}
		if fabricSet(set, profile.Name) {
			visible = append(visible, id)
		}
	}
	return ncli.WriteCommandResult(cmd, visible, nil)
}
