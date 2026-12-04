package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/snapshot"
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
			c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: raw, RecordedAt: at})
		}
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
		hits, err := collectionReuse(t.Context(), profile, []device.Device{test.device}, root, test.now, 5*time.Minute)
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
				Path     string
				Receipts []cache.Receipt
			}
		}
		if code != ExitOK || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Result.Receipts) != 1 || doc.Result.Receipts[0].Source != cache.SourceReused {
			t.Fatalf("collect %d (%d): %s %s", i, code, &out, &diag)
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
	if err := collectBatch(cmd, e, []device.Device{d}, root, 1, func(context.Context, device.Device) (capture.Capture, error) {
		return capture.Capture{}, failure.New(failure.CodeUnreachable, "fixture")
	}); err == nil {
		t.Fatal("unreachable sample reported success")
	}
	if _, err := old.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	hits, err := collectionReuse(t.Context(), e, []device.Device{d}, root, time.Now().UTC(), 5*time.Minute)
	if err != nil || len(hits) != 0 {
		t.Fatalf("failed current receipt reused older bytes: %v %v", len(hits), err)
	}
}
