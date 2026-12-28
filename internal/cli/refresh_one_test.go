package cli

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// refresh.one delegates to collectBatch. Rotate the active baseline inside the
// simulated fetch to verify that publication uses the pre-collection selection.
func TestRefreshOneFreezesReviewedReferences(t *testing.T) {
	t.Parallel()
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 2, LocalHosts: 2, RemoteHosts: 2})
	intent, err := fabric.EncodeIntent(g.Intent)
	if err != nil {
		t.Fatal(err)
	}
	d := bootstrap.Switch(g.Intent.Regions[0].Switches[0].Mgmt.Addr)
	e := testEnv(&bytes.Buffer{}, &bytes.Buffer{})
	e.home, e.environmentName, e.linked = t.TempDir(), "lab", true
	layout := nboot.Env{App: bootstrap.App, Home: e.home, Environ: e.environ}
	path, err := environment.Path(layout.DatabaseTarget("lab"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	register := func(kind, version string, body []byte) app.ReferenceInfo {
		t.Helper()
		ref, err := app.RegisterReference(t.Context(), path, "lab", kind, version, body)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	activate := func(ref app.ReferenceInfo) error {
		_, err := app.ActivateReference(t.Context(), path, "lab", ref.Kind, ref.Version, ref.Digest)
		return err
	}
	v1 := register("baseline", "v1", []byte("schema: 1\ndefault: {features: [bgp]}\n"))
	v2 := register("baseline", "v2", []byte("schema: 1\ndefault: {features: [lldp]}\n"))
	pinned := register("intent", "i1", intent)
	for _, ref := range []app.ReferenceInfo{v1, pinned} {
		if err := activate(ref); err != nil {
			t.Fatal(err)
		}
	}
	caller := op.Caller{Environment: "lab", Actor: "reader", TokenID: "one", Managed: true, PolicyDigest: "p", Key: bytes.Repeat([]byte{1}, 32)}
	ctx := op.WithCaller(t.Context(), caller)
	ctx = (op.Operation{}).WithDeviceAuthorization(ctx, func(module string, target device.Device) bool { return module == "fabric" && target.ID == d.ID })
	ctx, committed := evidence.TrackCollection(ctx, "fabric")
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(ctx)
	cmd.Flags().Bool("quiet", true, "")
	cmd.Flags().Duration("max-age", 0, "")
	err = collectBatch(cmd, e, []device.Device{d}, t.TempDir(), 1, func(_ context.Context, d device.Device) (fleet.Observation, error) {
		at := time.Now().UTC()
		body := g.Outputs[d.Mgmt][nxos.RunningConfig]
		c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, ""), Outputs: []capture.Output{
			{Command: nxos.RunningConfig, Raw: body, RecordedAt: at, Identity: cache.IdentityMatched, CollectionID: "fixture-source"},
		}}
		return fleet.Observation{Capture: c, Freshness: cache.Freshness{Attempt: &cache.Receipt{Device: d, LastAttempt: at}}}, activate(v2)
	})
	if err != nil || committed() == "" {
		t.Fatalf("publication failed %v", err)
	}
	page, err := app.ReadInsight(ctx, path, "reference.list", app.InsightRequest{Environment: "lab", Collection: committed()})
	if err != nil || len(page.References) != 2 {
		t.Fatalf("reviewed references missing %v %+v", err, page.Gaps)
	}
	for i, want := range []app.ReferenceInfo{v1, pinned} {
		got := page.References[i]
		if got.Version != want.Version || got.Kind != want.Kind || got.Digest != want.Digest {
			t.Fatalf("historical %s drifted to %s", want.Kind, got.Version)
		}
	}
}
