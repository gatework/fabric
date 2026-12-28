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

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestCollectPreviewIntersectsConfiguredIntent(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	dir := filepath.Join(home, ".gatework")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	intent, err := filepath.Abs("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fabric.yml"), []byte("intent: "+intent+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "exports")
	for _, tc := range []struct {
		args []string
		name string
	}{
		{[]string{"--select", "198.51.100.11", "--select", "192.0.2.200"}, "DC1-LEF01"},
		{[]string{"--select", "role=leaf", "--exclude", "198.51.100.11"}, "DC1-LEF02"},
		{[]string{"--select", "192.0.2.200"}, ""},
	} {
		var out, diag bytes.Buffer
		e := testEnv(&out, &diag)
		e.home = home
		args := append([]string{"collect", "--dry-run", "--quiet", "--json", "--output", root, "--env-file", filepath.Join(home, "missing.env")}, tc.args...)
		if code := run(t.Context(), args, e); code != ExitOK || diag.Len() != 0 {
			t.Fatalf("selection %v: exit %d, stderr %q", tc.args, code, diag.String())
		}
		var got struct {
			Result struct{ Targets []device.Device }
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		rows := got.Result.Targets
		var doc map[string]any
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc["operation"] != "fabric.collect.preview" || doc["result_version"] != float64(1) {
			t.Fatalf("wrong preview operation: %s", &out)
		}
		preview, err := collection.DecodePreview(doc)
		if (err == nil) != (tc.name != "") || len(preview.Targets) != len(rows) {
			t.Fatalf("admission for %v: %+v, %v", tc.args, preview, err)
		}
		if tc.name == "" {
			if rows == nil || len(rows) != 0 {
				t.Fatalf("outside intent: %+v", rows)
			}
		} else if len(rows) != 1 || rows[0].Name != tc.name || rows[0].Platform != "cisco_nxos" {
			t.Fatalf("selection %v: %+v", tc.args, rows)
		}
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("preview created an export: %v", err)
	}
}

func TestCollectConfiguredEnvironmentKeepsInventoryIdentity(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	config := filepath.Join(home, ".gatework")
	network := filepath.Join(config, "environments")
	if err := os.MkdirAll(network, 0o700); err != nil {
		t.Fatal(err)
	}
	intent, err := filepath.Abs("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		filepath.Join(network, "lab.yml"): "inventory: devices.yml\n",
		filepath.Join(network, "devices.yml"): "devices:\n" +
			"  - {id: logical-leaf, mgmt: 198.51.100.11, platform: cisco_nxos, labels: {view: fabric}}\n" +
			"  - {id: ordinary-switch, mgmt: 192.0.2.200, platform: cisco_nxos}\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		settings string
		count    int
	}{{"environment: lab\n", 0}, {"environment: lab\nintent: " + intent + "\n", 1}} {
		if err := os.WriteFile(filepath.Join(config, "fabric.yml"), []byte(tc.settings), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		e := testEnv(&out, &diag)
		e.home = home
		args := []string{"collect", "--json", "--dry-run", "--quiet", "--configured-members", "--environment", "lab"}
		if code := run(t.Context(), args, e); code != ExitOK {
			t.Fatalf("environment preview: exit %d: %s", code, diag.String())
		}
		var preview struct {
			Result struct{ Targets []device.Device }
		}
		if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
			t.Fatal(err)
		}
		targets := preview.Result.Targets
		if targets == nil || len(targets) != tc.count || len(targets) == 1 && (targets[0].ID != "logical-leaf" || targets[0].Labels["view"] != "fabric") {
			t.Fatalf("wrong environment membership: %+v", targets)
		}
	}
}

func TestCollectQuietRetainsSnapshotPath(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().Bool("quiet", true, "")
	targets, err := collectTargets(t.Context(), "", []string{"192.0.2.11"})
	if err != nil {
		t.Fatal(err)
	}
	err = collectBatch(cmd, e, targets, t.TempDir(), 1, func(_ context.Context, d device.Device) (inventory.Observation, error) {
		return inventory.Observation{Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: "show version", Raw: "version", RecordedAt: time.Now()}}}}, nil
	})
	if err != nil || diag.Len() != 0 {
		t.Fatalf("quiet: %v stderr %q", err, diag.String())
	}
	var result struct {
		Result struct {
			Path     string
			Receipts []cache.Receipt
		}
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(result.Result.Path, "collection.json")); err != nil {
		t.Fatal(err)
	}
	if len(result.Result.Receipts) != 1 || result.Result.Receipts[0].Stored {
		t.Fatal("export must not claim that a current snapshot was merged")
	}
	receipt := result.Result.Receipts[0]
	proof := receipt.Dimensions[0].Commands[0]
	c, err := snapshot.ReadDir(t.Context(), filepath.Join(result.Result.Path, receipt.Device.Mgmt.String()))
	if err != nil {
		t.Fatal(err)
	}
	o, ok := c.Answer(proof.Command)
	if !ok || o.Digest() != proof.Digest || !o.RecordedAt.Equal(proof.ObservedAt) || c.DeviceKey != receipt.DeviceKey() {
		t.Fatal("batch body does not match its command and identity receipt")
	}
}
