package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

func TestDimensionPreviewIsScopedBeforeCredentials(t *testing.T) {
	t.Parallel()
	code, out, diag := runCLI(t, "collect", "--intent", testIntent, "--select", "198.51.100.11", "--dimension", "bgp_evpn", "--dimension", "interfaces", "--dimension", "bgp_evpn", "--dry-run", "--json")
	var doc struct {
		Result struct {
			Targets []device.Device
			Plan    collectionPlan
		}
	}
	if code != ExitOK || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Targets) != 1 {
		t.Fatalf("preview: %d %s %s", code, out, diag)
	}
	p := doc.Result.Plan
	if !slices.Equal(p.Dimensions, []evidence.Dimension{"configuration", "bgp_evpn", "interfaces"}) || !slices.Equal(p.Required, []evidence.Dimension{"configuration", "interfaces"}) || !slices.Equal(p.Conditional, []evidence.Dimension{"bgp_evpn"}) || len(p.Optional) != 0 {
		t.Fatalf("plan %+v", p)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no explicit target", nil},
		{"only exclude", []string{"--exclude", "192.0.2.10"}},
		{"empty dimension", []string{"--all", "--dimension=", "--dry-run"}},
		{"unknown dimension", []string{"--all", "--dimension", "not-a-probe", "--dry-run"}},
		{"conflicting scope", []string{"--all", "--host", "192.0.2.1", "--dry-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, diag := runCLI(t, append([]string{"collect", "--no-settings", "--json"}, tc.args...)...)
			if code == ExitOK || !json.Valid([]byte(out)) || strings.Contains(diag, "密码") {
				t.Fatalf("invalid plan %d %s %s", code, out, diag)
			}
		})
	}
}

func TestScopedReuseDoesNotReplayOtherDimensions(t *testing.T) {
	t.Parallel()
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 1})
	addr := g.Intent.Regions[0].Switches[0].Mgmt.Addr
	d := bootstrap.Switch(addr)
	now := time.Now().UTC()
	c := capture.Capture{Host: addr, DeviceKey: cache.DeviceKey(d, "")}
	for _, p := range nxos.Probes() {
		if raw, ok := g.Outputs[addr][p.Command]; ok {
			at := now.Add(-time.Hour)
			if p.Command == nxos.RunningConfig {
				at = now.Add(-time.Minute)
			}
			c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: raw, RecordedAt: at, Identity: cache.IdentityMatched, CollectionID: "scoped"})
		}
	}
	if len(c.Outputs) < 2 {
		t.Fatal("expected multiple probes")
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	if err := collectBatch(cmd, e, []device.Device{d}, t.TempDir(), 1, func(context.Context, device.Device) (inventory.Observation, error) {
		return inventory.Observation{Capture: c}, nil
	}); err != nil {
		t.Fatal(err)
	}
	e.collectionPlan.Dimensions = []evidence.Dimension{"configuration"}
	hits, err := collectionReuse(t.Context(), e, []device.Device{d}, now, 5*time.Minute)
	if err != nil || len(hits[addr].Outputs) != 1 || hits[addr].Outputs[0].Command != nxos.RunningConfig {
		t.Fatalf("reuse returned %d commands: %v", len(hits[addr].Outputs), err)
	}
	// A configuration-only refresh does not erase existing CDP metadata.
	// A coordinated assessment still requires its own CDP witness.
	refreshed := hits[addr].Capture
	refreshed.Outputs[0].RecordedAt = now
	if err := collectBatch(cmd, e, []device.Device{d}, t.TempDir(), 1, func(context.Context, device.Device) (inventory.Observation, error) {
		return inventory.Observation{Capture: refreshed}, nil
	}); err != nil {
		t.Fatal(err)
	}
	layout := nboot.Env{Home: e.home, Environ: e.environ}
	name := layout.EnvironmentName(nil)
	path, err := environment.Path(layout.DatabaseTarget(name), name)
	if err != nil {
		t.Fatal(err)
	}
	dims := []evidence.Dimension{"configuration", "cdp"}
	rows, err := environment.CurrentDimensions(t.Context(), path, name, "fabric", []device.Device{d}, dims)
	if err != nil || len(rows) != 2 || rows[0].CollectionID == rows[1].CollectionID {
		t.Fatalf("lost independently refreshed dimensions: %+v %v", rows, err)
	}
	for _, r := range rows {
		at := now
		if r.Dimension == "cdp" {
			at = now.Add(-time.Hour)
		}
		if !r.ObservedAt.Equal(at) || r.AttemptID != r.CollectionID || r.Fallback {
			t.Fatalf("invented new sample or failure: %+v", r)
		}
	}
	e.collectionPlan.Dimensions = dims
	hits, err = collectionReuse(t.Context(), e, []device.Device{d}, now, 2*time.Hour)
	if err != nil || len(hits) != 0 {
		t.Fatalf("reused CDP from an earlier publication: %+v %v", hits, err)
	}
}

func TestExportFailurePreservesCommittedReceipt(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root := t.TempDir()
	e.environ = map[string]string{"GATEWORK_HOME": root}
	target := filepath.Join(root, "blocked")
	if err := os.WriteFile(target, []byte("reserved"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().String("output", "", "")
	if err := cmd.Flags().Set("output", target); err != nil {
		t.Fatal(err)
	}
	d := bootstrap.Switch(netip.MustParseAddr("192.0.2.44"))
	err := collectBatch(cmd, e, []device.Device{d}, target, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname leaf\n", RecordedAt: time.Now().UTC(), Identity: cache.IdentityMatched, CollectionID: "test"}}}
		return inventory.Observation{Capture: c}, nil
	})
	var doc struct {
		Result struct {
			ID                string `json:"collection_id"`
			Committed, Latest bool
			Failures          []string `json:"delivery_failures"`
		}
	}
	if err == nil || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.ID == "" || !doc.Result.Committed || !doc.Result.Latest || !slices.Equal(doc.Result.Failures, []string{"export"}) {
		t.Fatalf("receipt %v %s", err, &out)
	}
	db := filepath.Join(root, "environments", "default", "data", "environment.sqlite")
	batches, err := environment.ListBatches(t.Context(), db, environment.CollectionRef{Module: "fabric", Environment: "default"}, 1)
	if err != nil || len(batches) != 1 || batches[0].ID != doc.Result.ID {
		t.Fatalf("committed %v %v", batches, err)
	}
}

func TestTargetGuardRunsBeforeReuseOrExport(t *testing.T) {
	t.Parallel()
	d := bootstrap.Switch(netip.MustParseAddr("192.0.2.29"))
	called := false
	blocked := errors.New("changed selection")
	ctx := collection.WithTargetGuard(t.Context(), func(actual []device.Device) error {
		called = true
		if len(actual) != 1 || actual[0].Mgmt != d.Mgmt {
			t.Fatal("guard checked wrong device")
		}
		return blocked
	})
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(ctx)
	output := filepath.Join(t.TempDir(), "no-batch")
	err := collectBatch(cmd, env{}, []device.Device{d}, output, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		t.Fatal("guard bypassed")
		return inventory.Observation{}, nil
	})
	if !called || !errors.Is(err, blocked) {
		t.Fatalf("guard result %v", err)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("guard changed storage: %v", err)
	}
}

func TestExportProtectsBatchAndPublishesRoutingDimensions(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root, target := t.TempDir(), t.TempDir()
	e.environ = map[string]string{"GATEWORK_HOME": root}
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().String("output", "", "")
	if err := cmd.Flags().Set("output", target); err != nil {
		t.Fatal(err)
	}
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 1})
	d := bootstrap.Switch(g.Intent.Regions[0].Switches[0].Mgmt.Addr)
	now := time.Now().UTC()
	err := collectBatch(cmd, e, []device.Device{d}, target, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		c := capture.Capture{Host: d.Mgmt}
		for _, p := range nxos.Probes() {
			if raw, ok := g.Outputs[d.Mgmt][p.Command]; ok {
				c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: raw, RecordedAt: now, Identity: cache.IdentityMatched, CollectionID: "test"})
			}
		}
		return inventory.Observation{Capture: c}, nil
	})
	var doc struct {
		Result struct {
			ID   string `json:"collection_id"`
			Path string
		}
	}
	if err != nil || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.ID == "" {
		t.Fatalf("receipt %v %s", err, &out)
	}
	b, err := os.ReadFile(filepath.Join(doc.Result.Path, "collection.json"))
	if err != nil || !bytes.Contains(b, []byte(doc.Result.ID)) {
		t.Fatalf("export missing committed ID %v", err)
	}
	db := filepath.Join(root, "environments", "default", "data", "environment.sqlite")
	policy := environment.Retention{Modules: []string{"fabric"}, FullDays: 7, DailyDays: 30}
	summary, err := environment.PreviewHistory(t.Context(), db, "default", policy, now.AddDate(0, 2, 0))
	if err != nil || summary.Held != 1 {
		t.Fatalf("unprotected export %+v %v", summary, err)
	}
	dims := []evidence.Dimension{"bgp_evpn", "cdp", "interfaces", "ospf"}
	rows, err := environment.CurrentDimensions(t.Context(), db, "default", "fabric", []device.Device{d}, dims)
	if err != nil || len(rows) != len(dims) {
		t.Fatalf("current dimensions %+v %v", rows, err)
	}
	for _, r := range rows {
		if r.CollectionID != doc.Result.ID || r.AttemptID != doc.Result.ID || r.Fallback || !r.Status.Complete() || !r.ObservedAt.Equal(now) {
			t.Fatalf("lost current evidence %+v", r)
		}
	}
}
