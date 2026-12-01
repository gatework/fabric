package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/store"
)

func TestAcquisitionVocabularyAndScope(t *testing.T) {
	for _, name := range []string{"check", "health", "locate", "capacity", "topology"} {
		code, help, _ := runCLI(t, name, "--help")
		if code != ExitOK || !strings.Contains(help, "--collect") || !strings.Contains(help, "--select") || strings.Contains(help, "--online") {
			t.Errorf("%s acquisition flags", name)
		}
	}
	for _, legacy := range []string{"--online", "--refresh", "--workers"} {
		code, _, msg := runCLI(t, "health", legacy)
		if code != ExitError || !strings.Contains(msg, "--") {
			t.Errorf("%s: %d %s", legacy, code, msg)
		}
	}
	code, out, _ := runCLI(t, "health", "--snapshot", snapshotDir(t), "--select", "198.51.100.12", "--json")
	if code == ExitError || strings.Contains(out, "DC1-LEF01") || !strings.Contains(out, "DC1-LEF02") {
		t.Fatalf("scope: %d %.300s", code, out)
	}
	code, _, msg := runCLI(t, "locate", "10.0.0.3", "--no-settings", "--snapshot", filepath.Join(t.TempDir(), "missing"))
	if code != ExitIncomplete || !strings.Contains(msg, "collect") {
		t.Fatalf("missing evidence: %d %s", code, msg)
	}
	code, out, _ = runCLI(t, "health", "--no-settings", "--snapshot", filepath.Join(t.TempDir(), "missing"), "--json")
	if code != ExitIncomplete || !strings.Contains(out, `"source": "unavailable"`) || !strings.Contains(out, `"regions": []`) {
		t.Fatalf("missing stored evidence returned %d %q", code, out)
	}

}

func TestCollectionStatusSeparateFromHealth(t *testing.T) {
	code, out, diag := runCLI(t, "collection", "status", "--snapshot", snapshotDir(t), "--json")
	var v struct {
		Schema string
		Result struct{ Devices []json.RawMessage }
	}
	if code == ExitError || json.Unmarshal([]byte(out), &v) != nil || v.Schema != "fabric.collection.status.v1" || len(v.Result.Devices) != 2 {
		t.Fatalf("status: %d %.180s %s", code, out, diag)
	}
}

func TestCollectIntersectionWithIntent(t *testing.T) {
	in, err := bootstrap.ReadIntent(testIntent)
	if err != nil {
		t.Fatal(err)
	}
	c := &cobra.Command{}
	c.Flags().String("region", "dc1", "")
	c.Flags().String("switch", "", "")
	selector := c.Flags().StringArray("select", nil, "")
	*selector = []string{"198.51.100.11"}
	targets, err := collectTargets(in, c)
	if err != nil || len(targets) != 1 || targets[0].Name != "DC1-LEF01" {
		t.Fatalf("targets %+v %v", targets, err)
	}
	*selector = []string{"192.0.2.222"}
	if _, err := collectTargets(in, c); err == nil {
		t.Fatal("unknown target widened the collection")
	}
	*selector = []string{"site=unknown"}
	if _, err := collectTargets(in, c); err == nil {
		t.Fatal("unknown site widened the collection")
	}
}

func TestQueryKeepsValidTargetWhenAnotherReceiptIsDamaged(t *testing.T) {
	dir := snapshotDir(t)
	if err := os.WriteFile(filepath.Join(dir, "198.51.100.12", "03-show-running-config.output"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "collection", "status", "--snapshot", dir, "--json")
	if code != ExitIncomplete || !strings.Contains(out, "DC1-LEF01") || !strings.Contains(out, "integrity_mismatch") {
		t.Fatalf("status %d %s", code, out)
	}
}

func TestMaxAgeReusesVerifiedCompleteReceiptsWithoutCredentials(t *testing.T) {
	root := t.TempDir()
	b, err := store.NewCollectionBatch(root, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 2, LocalHosts: 2, RemoteHosts: 2})
	target := g.Intent.Regions[0].Switches[0]
	c := capture.Capture{Host: target.Mgmt.Addr}
	now := time.Now().Add(-time.Minute).UTC()
	for _, p := range nxos.Probes() {
		if raw, ok := g.Outputs[c.Host][p.Command]; ok {
			c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: raw, RecordedAt: now})
		}
	}
	if err := snapshot.Write(t.Context(), b.Root(), c); err != nil {
		t.Fatal(err)
	}
	d := bootstrap.Switch(c.Host)
	mustMiss := func(environment string, device ndevice.Device) {
		t.Helper()
		hits, err := workflow.Reusable(t.Context(), b.Root(), environment, []ndevice.Device{device}, time.Now(), 5*time.Minute)
		if err != nil || len(hits) > 0 {
			t.Fatalf("unexpected reuse for %s %+v: %v %v", environment, device, hits, err)
		}
	}
	mustMiss("", d) // historical exports remain readable but have no proof of target identity
	batch := collectedBatch{Devices: []snapshot.DeviceReceipt{{Mgmt: c.Host.String(), Receipt: cache.Receipt{Device: d, Stored: true, Source: cache.SourceCollected}}}}
	if _, err := b.WriteJSON(t.Context(), "collection.json", batch); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*ndevice.Device){
		func(d *ndevice.Device) { d.ID = "replacement" },
		func(d *ndevice.Device) { d.Platform = "replacement" },
		func(d *ndevice.Device) { d.Labels = map[string]string{"view": "replacement"} },
	} {
		other := d
		change(&other)
		mustMiss("", other)
	}
	mustMiss("another-environment", d)
	if _, err := b.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, out, diag := runCLI(t, "collect", "--no-settings", "--select", c.Host.String(), "--collection-dir", root, "--max-age", "5m", "--json")
	var v struct{ Result collectedBatch }
	if err := json.Unmarshal([]byte(out), &v); err != nil || code != 0 || len(v.Result.Devices) != 1 || v.Result.Devices[0].Source != "reused" {
		t.Fatalf("code %d diag %s result %.200s error %v", code, diag, out, err)
	}
	fetched, err := snapshot.Raw(t.Context(), filepath.Join(v.Result.Path, c.Host.String()))
	if err != nil || !fetched.RecordedAt().Equal(now) {
		t.Fatalf("wrong reuse time %v %v", fetched.RecordedAt(), err)
	}
	if code, _, _ := runCLI(t, "collect", "--no-settings", "--select", c.Host.String(), "--collection-dir", root, "--max-age", "1s"); code != ExitError {
		t.Fatalf("stale evidence reused without credentials: %d", code)
	}
}

func TestThresholdIsExplicitAndIncompleteTakesPriority(t *testing.T) {
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 2, LocalHosts: 2, RemoteHosts: 2})
	target := g.Intent.Regions[0].Switches[0].Mgmt.Addr
	g.Outputs[target]["show running-config"] += "\nsnmp-server community test-fixture group network-operator\n"
	dir := t.TempDir()
	if err := g.Write(dir); err != nil {
		t.Fatal(err)
	}
	intent := filepath.Join(t.TempDir(), "intent.yaml")
	body, err := fabric.EncodeIntent(g.Intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(intent, body, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--no-settings", "--snapshot", dir, "--intent", intent, "--json"}
	for _, tt := range []struct {
		floor string
		want  int
	}{{"", 0}, {"critical", 0}, {"medium", 3}} {
		opts := append([]string{}, args...)
		if tt.floor != "" {
			opts = append(opts, "--fail-on", tt.floor)
		}
		code, out, diag := runCLI(t, opts...)
		if code != tt.want || !strings.Contains(out, "fabric.snmp_weak") {
			t.Fatalf("floor %q code %d diag %s", tt.floor, code, diag)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, target.String(), "*-show-cdp-neighbors-detail.output"))
	if len(files) != 1 {
		t.Fatalf("unexpected fixture: %v", files)
	}
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, append(args, "--fail-on", "medium")...); code != ExitIncomplete {
		t.Fatalf("partial result exited %d", code)
	}
}

func TestEnvironmentCacheFeedsOfflineHealth(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     "inventory: devices.yml\nenv_file: absent.env\n",
		"devices.yml": "devices:\n  - {id: leaf1, name: leaf1, platform: cisco_nxos, mgmt: 198.51.100.11}\n",
	} {
		if err := os.WriteFile(filepath.Join(cfg, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	e := testEnv(&stdout, &stderr)
	e.home = home
	call := func(args ...string) (int, string) {
		stdout.Reset()
		stderr.Reset()
		code := run(t.Context(), args, e)
		return code, stdout.String()
	}
	src := snapshotDir(t)
	if code, out := call("cache", "import", src, "--environment", "lab", "--json"); code != ExitOK {
		t.Fatalf("import %d: %s %s", code, out, stderr.String())
	}
	for _, args := range [][]string{nil, {"--offline"}} {
		code, out := call(append([]string{"health", "--environment", "lab", "--select", "198.51.100.11", "--format", "json"}, args...)...)
		var doc struct {
			Schema    string
			Result    json.RawMessage
			Freshness struct{ Path, Source string }
		}
		if code == ExitError || json.Unmarshal([]byte(out), &doc) != nil || doc.Schema != "fabric.health.v1" || doc.Freshness.Source != "stored" || doc.Freshness.Path == "" || !strings.Contains(string(doc.Result), "leaf1") || strings.Contains(string(doc.Result), "DC1-LEF02") {
			t.Fatalf("environment evidence %d: %s %s", code, out, stderr.String())
		}
	}
	code, out := call("diff", "--from", src, "--environment", "lab", "--select", "198.51.100.11", "--json")
	var doc struct {
		Result struct {
			To       string
			Switches []struct {
				ConfigKnown    bool `json:"config_known"`
				Added, Removed int
			}
		}
	}
	if code != ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || doc.Result.To != "lab" || len(doc.Result.Switches) != 1 || !doc.Result.Switches[0].ConfigKnown || doc.Result.Switches[0].Added+doc.Result.Switches[0].Removed != 0 {
		t.Fatalf("identical saved environment configuration: %d %s %s", code, out, &stderr)
	}
	path := filepath.Join(src, "198.51.100.11", "03-show-running-config.output")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(body, []byte("hostname DC1-LEF01"), []byte("hostname DC1-LEF99"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	code, out = call("diff", "--from", src, "--environment", "lab", "--select", "198.51.100.11", "--json")
	if code != ExitIncomplete || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Switches) != 1 || !doc.Result.Switches[0].ConfigKnown || doc.Result.Switches[0].Added+doc.Result.Switches[0].Removed == 0 {
		t.Fatalf("changed saved environment configuration: %d %s %s", code, out, &stderr)
	}

}

func TestInterruptedExportKeepsPreviousFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intent.yaml")
	original := []byte("fabric: previous\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	if err := writeOutput(cmd, path, []byte("replacement")); err == nil {
		t.Fatal("interrupted export succeeded")
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, original) {
		t.Fatalf("previous export was changed: %q, %v", current, err)
	}
}
