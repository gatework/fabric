package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
)

func TestOfflineRiskCommands(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root := t.TempDir()
	e.environ = map[string]string{"GATEWORK_CONFIG_HOME": t.TempDir(), "GATEWORK_DATA_HOME": root}
	d := device.Device{ID: "synthetic", Mgmt: netip.MustParseAddr("192.0.2.15"), Platform: nxos.Platform}
	m := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable}}
	batch := environment.Collection{Module: "fabric", ID: "only", Started: time.Now(), Devices: []environment.Member{m}}
	if err := environment.Publish(t.Context(), bootstrap.VersionedDir(root), "lab", batch); err != nil {
		t.Fatal(err)
	}
	invoke := func(want int, args ...string) {
		t.Helper()
		out.Reset()
		diag.Reset()
		if code := run(t.Context(), append(args, "--environment", "lab", "--json"), e); code != want || !json.Valid(out.Bytes()) {
			t.Fatalf("%v: %d %s %s", args, code, &diag, &out)
		}
	}
	invoke(0, "risk", "schedule", "--once")
	var scan struct{ Result app.ScanResult }
	if err := json.Unmarshal(out.Bytes(), &scan); err != nil || scan.Result.Gaps == 0 || scan.Result.Reused || scan.Result.Collection != "only" {
		t.Fatal(scan, err)
	}
	invoke(0, "risk", "scan", "--collection-id", "only")
	if err := json.Unmarshal(out.Bytes(), &scan); err != nil || !scan.Result.Reused {
		t.Fatal(scan, err)
	}
	invoke(ExitIncomplete, "risk", "list", "--collection-id", "only")
	var doc struct {
		Result  app.Insight
		Status  string
		Issues  []app.Gap
		Actions []app.NextAction `json:"next_actions"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.GapCount == 0 || doc.Result.Coverage == "complete" || doc.Status != "partial" || len(doc.Issues) == 0 || len(doc.Actions) == 0 {
		t.Fatal(doc, err)
	}
	invoke(ExitIncomplete, "evidence", "object.resolve", "--collection-id", "only")
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Result.Objects) != 1 {
		t.Fatal(doc, err)
	}
	for _, args := range [][]string{{"risk", "list"}, {"evidence", "object.resolve"}} {
		out.Reset()
		diag.Reset()
		code := run(t.Context(), append(args, "--collection-id", "only", "--environment", "lab"), e)
		if code != ExitIncomplete || json.Valid(out.Bytes()) || !bytes.Contains(out.Bytes(), []byte("缺口")) || !bytes.Contains(out.Bytes(), []byte("only")) {
			t.Fatalf("%v: %d %s %s", args, code, &out, &diag)
		}
	}
	invoke(ExitIncomplete, "status")
	if !bytes.Contains(out.Bytes(), []byte(`"operation":"fabric.workflow"`)) || !bytes.Contains(out.Bytes(), []byte(`"collection_id":"only"`)) {
		t.Fatal(&out)
	}
	invoke(ExitIncomplete, "workflow")
	if !bytes.Contains(out.Bytes(), []byte(`"task":"status"`)) {
		t.Fatal(&out)
	}
	if matches, _ := filepath.Glob(filepath.Join(bootstrap.VersionedDir(root), "*.identity-key")); len(matches) != 1 {
		t.Fatal(matches)
	}
}
