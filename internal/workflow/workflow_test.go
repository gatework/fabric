package workflow_test

import (
	"context"
	"slices"
	"testing"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/workflow"
	"github.com/gatework/fabric/status"
)

func writeBundle(tb testing.TB, b *workflow.Bundle) string {
	tb.Helper()
	st, err := store.Open(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	if err := workflow.WriteBundle(context.Background(), st, b); err != nil {
		tb.Fatal(err)
	}
	return st.Root()
}

func TestStatusRetainsPartialCollection(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	first, second := f.Switches[0], f.Switches[1]
	f.Switches = f.Switches[:1]
	first.Coverage = first.Coverage.With(device.DimBGP, evidence.StatusComplete)
	results := []workflow.CollectResult{
		{Mgmt: first.Key(), Commands: 2, Error: "command_timeout"},
		{Mgmt: second.Key(), Error: "authentication_failed"},
	}
	if err := f.RecordCollectionFailures(results, 24); err != nil {
		t.Fatal(err)
	}
	rep, checks, err := workflow.Status(t.Context(), workflow.CheckRequest{Fleet: f})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Regions) != 1 || len(rep.Regions[0].Switches) != 2 || !checks.Incomplete() {
		t.Fatalf("missing targets or incomplete rules: %+v", rep)
	}
	if first.Coverage.Status(device.DimBGP) != evidence.StatusComplete || first.Coverage.Status(device.DimMACs) != evidence.StatusFailed {
		t.Fatal("partial session lost observed evidence or did not record the missing probe")
	}
	for _, sw := range rep.Regions[0].Switches {
		if sw.Sessions.Known || sw.NVEPeers.Known {
			t.Errorf("%s reports a known peer denominator with a missing peer configuration", sw.Name)
		}
		if sw.Name == second.Name && (sw.Level != status.LevelUnknown || !slices.Contains(sw.Missing, device.DimConfig)) {
			t.Errorf("zero-output target health %+v", sw)
		}
	}
}

func TestPlanRefusesIncompleteEvidence(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Switches[0].Config = nil
	b, err := workflow.Plan(workflow.PlanRequest{Fleet: f})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Refused) != 1 || b.Refused[0].Switch != "DC1-LEF01" {
		t.Errorf("refused = %+v", b.Refused)
	}
}

func TestPlanNeedsIntent(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Intent = nil
	if _, err := workflow.Plan(workflow.PlanRequest{Fleet: f}); err == nil {
		t.Fatal("planned without intent")
	}
}

func TestImportAndCheck(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	in, conflicts := workflow.Adopt(&workflow.Fleet{Switches: f.Switches})
	if len(in.Regions) != 1 || len(conflicts) != 0 {
		t.Fatalf("import: %d regions, conflicts %+v", len(in.Regions), conflicts)
	}
	if err := in.Validate(); err != nil {
		t.Fatalf("imported intent invalid: %v", err)
	}
	rep, err := workflow.Check(t.Context(), workflow.CheckRequest{Fleet: f, Baseline: workflow.DeriveBaseline(f)})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Switches) != 2 || len(rep.Fabrics) != 1 {
		t.Errorf("report = %d switches %d fabrics", len(rep.Switches), len(rep.Fabrics))
	}
}
