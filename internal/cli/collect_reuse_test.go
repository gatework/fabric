package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/app"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netparse/observation"
)

func TestCollectionReusesOnlyVerifiedDeviceEvidence(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	at := now.Add(-time.Minute)
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 2, LocalHosts: 2, RemoteHosts: 2})
	addr := g.Intent.Regions[0].Switches[0].Mgmt.Addr
	d := bootstrap.Switch(addr)
	c := capture.Capture{Host: addr, DeviceKey: cache.DeviceKey(d, "")}
	for _, p := range nxos.Probes() {
		if raw, ok := g.Outputs[addr][p.Command]; ok {
			c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: raw, RecordedAt: at, Identity: cache.IdentityMatched, CollectionID: "fixture-source"})
		}
	}
	rejected := c
	rejected.Outputs = append([]capture.Output(nil), c.Outputs...)
	rejected.Outputs[0].Raw += "\n% Invalid command at '^' marker\n"
	if completeWithin(t.Context(), rejected, now, 5*time.Minute) {
		t.Fatal("reused rejected configuration")
	}
	root := t.TempDir()
	old, err := store.NewCollectionBatch(root, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(old.Root(), addr.String()), c); err != nil {
		t.Fatal(err)
	}
	row := map[string]any{"mgmt": addr.String(), "device": d, "stored": true, "source": cache.SourceCollected}
	if _, err := old.WriteJSON(t.Context(), "collection.json", map[string]any{"devices": []any{row}}); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	if hits, err := collectionReuse(t.Context(), e, []device.Device{d}, now, 5*time.Minute); err != nil || len(hits) != 0 {
		t.Fatalf("legacy directory reused: %v %v", hits, err)
	}
	seed := &cobra.Command{Use: "collect"}
	seed.SetContext(t.Context())
	seed.Flags().Bool("quiet", true, "")
	if err := collectBatch(seed, e, []device.Device{d}, root, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		return inventory.Observation{Capture: c, Freshness: cache.Freshness{Attempt: &cache.Receipt{Device: d, LastAttempt: at}}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	type scenario struct {
		name   string
		device device.Device
		env    string
		now    time.Time
	}
	misses := []scenario{{"expired", d, "", now.Add(time.Hour)}, {"future", d, "", at.Add(-time.Second)}, {"environment", d, "foreign", now}}
	other := d
	other.ID = "replacement"
	misses = append(misses, scenario{"different_id", other, "", now})
	other = d
	other.Platform = "different"
	misses = append(misses, scenario{"different_platform", other, "", now})
	other = d
	other.Labels = map[string]string{"view": "other"}
	misses = append(misses, scenario{"different_view", other, "", now})
	for _, test := range misses {
		profile := e
		profile.environmentName = test.env
		hits, err := collectionReuse(t.Context(), profile, []device.Device{test.device}, test.now, 5*time.Minute)
		if err != nil || len(hits) != 0 {
			t.Fatalf("%s reused = %v, err %v", test.name, len(hits), err)
		}
	}
	args := []string{"collect", "--host", addr.String(), "--output", root, "--max-age", "5m", "--quiet", "--json"}
	for i := range 2 {
		out.Reset()
		diag.Reset()
		code := run(t.Context(), args, e)
		var doc struct {
			Result struct {
				CollectionID string `json:"collection_id"`
				Path         string
				Receipts     []cache.Receipt
			}
		}
		if code != ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Result.Receipts) != 1 || doc.Result.Receipts[0].Source != cache.SourceReused {
			t.Fatalf("collect %d (%d): %s %s", i, code, &out, &diag)
		}
		layout := nboot.Env{Home: e.home, Environ: e.environ}
		dbPath, err := environment.Path(layout.DataRoot(), layout.EnvironmentName(nil))
		if err != nil {
			t.Fatal(err)
		}
		ref := environment.CollectionRef{Environment: layout.EnvironmentName(nil), Module: "fabric", ID: doc.Result.CollectionID}
		m, err := environment.LoadHandoff(t.Context(), dbPath, ref, doc.Result.Receipts[0].DeviceKey())
		if err != nil {
			t.Fatal(err)
		}
		reader, err := app.StoredFleetReader(t.Context(), layout, nboot.Environment{Name: ref.Environment, ConfigTTL: time.Hour, RuntimeTTL: time.Hour}, []device.Device{d}, inventory.ConfigOnly(), func(context.Context, device.Device) (inventory.Observation, error) {
			t.Fatal("a fixed batch hit consulted the fallback reader")
			return inventory.Observation{}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		stored, err := reader(t.Context(), d)
		if err != nil || stored.Freshness.Receipt == nil || !stored.Freshness.Receipt.BatchStored || stored.Freshness.Receipt.Stored {
			t.Fatalf("offline publication lost its storage receipt: %+v %v", stored.Freshness, err)
		}
		if stored.BatchID != ref.ID || stored.ObservationIDs[nxos.RunningConfig] == "" || !stored.Freshness.Receipt.LastAttempt.Equal(at) || !doc.Result.Receipts[0].LastAttempt.Equal(at) {
			t.Fatalf("republication lost provenance: batch %q refs %v attempt %v / %v", stored.BatchID, stored.ObservationIDs, stored.Freshness.Receipt.LastAttempt, doc.Result.Receipts[0].LastAttempt)
		}
		var p observation.Projection
		if err := json.Unmarshal(m.Projection, &p); err != nil {
			t.Fatal(err)
		}
		steps := make([]observation.Step, len(m.Capture.Outputs))
		for j, o := range m.Capture.Outputs {
			step := observation.Step{At: o.RecordedAt, Successful: o.OK(), Dimensions: map[evidence.Dimension]evidence.Status{}}
			for _, dim := range m.Receipt.Dimensions {
				for _, proof := range dim.Commands {
					if proof.Command == o.Command && proof.Digest == o.Digest() {
						step.Dimensions[dim.Dimension] = dim.Status
					}
				}
			}
			steps[j] = step
		}
		if err := p.Validate(d.Mgmt, steps); err != nil || p.Snapshot.Kind != observation.Fabric || !p.Snapshot.At.Equal(at) {
			t.Fatalf("invalid handoff: %v %+v", err, p.Snapshot.Evidence)
		}
		obs, err := snapshot.ReadDir(t.Context(), filepath.Join(doc.Result.Path, addr.String()))
		if err != nil || !obs.RecordedAt().Equal(at) || obs.Outputs[0].Digest() != c.Outputs[0].Digest() {
			t.Fatalf("observation timestamp/body changed: %v", err)
		}
		if i == 0 {
			if err := os.Remove(store.LatestDir(root)); err != nil {
				t.Fatal(err)
			}
		}
	}
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	cmd.Flags().Bool("quiet", true, "")
	if err := collectBatch(cmd, e, []device.Device{d}, root, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		return inventory.Observation{}, failure.New(failure.CodeUnreachable, "fixture")
	}); err == nil {
		t.Fatal("unreachable sample reported success")
	}
	if _, err := old.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	hits, err := collectionReuse(t.Context(), e, []device.Device{d}, time.Now().UTC(), 5*time.Minute)
	if err != nil || len(hits) != 0 {
		t.Fatalf("failed current receipt reused older bytes: %v %v", len(hits), err)
	}
}

func TestCollectionPermissionStopsBeforeFetchOrExport(t *testing.T) {
	t.Parallel()
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, d device.Device) bool { return module == "fabric" && d.ID == "allowed" })
	root := filepath.Join(t.TempDir(), "private")
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(ctx)
	targets := []device.Device{{ID: "allowed"}, {ID: "denied"}}
	if err := previewCollection(cmd, targets); err == nil {
		t.Fatal("preview leaked an unselected member")
	}
	if err := collectBatch(cmd, env{}, targets, root, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		t.Error("denied collection dialed a device")
		return inventory.Observation{}, nil
	}); err == nil {
		t.Fatal("denied collection succeeded")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("denied collection created files: %v", err)
	}
}
