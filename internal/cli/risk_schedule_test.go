package cli

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/job"
	"github.com/gatework/netops/v2/store/environment"
)

func TestRiskScheduleReportsDeferredEvidence(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root := t.TempDir()
	e.environ = map[string]string{"GATEWORK_CONFIG_HOME": t.TempDir(), "GATEWORK_DATA_HOME": root}
	now := time.Now().UTC()
	for i, id := range []string{"bad", "ready"} {
		d := device.Device{ID: id, Mgmt: netip.MustParseAddr("192.0.2.15"), Platform: []string{"unsupported", nxos.Platform}[i]}
		m := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}
		at := now.Add(time.Duration(i-1) * time.Minute)
		batch := environment.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: []environment.Member{m}}
		if err := environment.Publish(t.Context(), bootstrap.VersionedDir(root), "lab", batch); err != nil {
			t.Fatal(err)
		}
	}
	code := run(t.Context(), []string{"risk", "schedule", "--once", "--environment", "lab", "--json"}, e)
	var doc struct{ Result app.ScanResult }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != ExitIncomplete || doc.Result.Deferred != 1 || doc.Result.NextRetry == "" || doc.Result.Collection != "ready" {
		t.Fatal(code, err, out.String(), diag.String())
	}
	path, err := environment.Path(bootstrap.VersionedDir(root), "lab")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := job.ParseSpec("*/15 * * * *", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	task := scheduledRisk(path, "lab", spec, false)
	summary, err := task.Run(t.Context())
	if failure.Primary(err) != failure.CodeIncomplete || summary != "archived=0 deferred=1" {
		t.Fatal(summary, err)
	}
	out.Reset()
	code = run(t.Context(), []string{"risk", "scan", "--collection-id", "ready", "--rebuild-index", "--verify-history", "--environment", "lab", "--json"}, e)
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 0 || !doc.Result.Reused {
		t.Fatal(code, err, out.String())
	}
}
