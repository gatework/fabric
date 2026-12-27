package deploy_test

import (
	"context"
	"testing"

	"github.com/gatework/netops/v2/store"

	"github.com/gatework/fabric/internal/assure"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
)

func writeBundle(tb testing.TB, b *review.Bundle) string {
	tb.Helper()
	st, err := store.Open(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	if err := review.WriteBundle(context.Background(), st, b); err != nil {
		tb.Fatal(err)
	}
	return st.Root()
}

func TestPlanRefusesIncompleteEvidence(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Switches[0].Config = nil
	b, err := review.Plan(review.PlanRequest{Fleet: f, Switches: leafNames()})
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
	if _, err := review.Plan(review.PlanRequest{Fleet: f, Switches: leafNames()}); err == nil {
		t.Fatal("planned without intent")
	}
}

func TestImportAndCheck(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	in, conflicts := assure.Adopt(&inventory.Fleet{Switches: f.Switches})
	if len(in.Regions) != 1 || len(conflicts) != 0 {
		t.Fatalf("import: %d regions, conflicts %+v", len(in.Regions), conflicts)
	}
	if err := in.Validate(); err != nil {
		t.Fatalf("imported intent invalid: %v", err)
	}
	rep, err := assure.Check(t.Context(), assure.CheckRequest{Fleet: f, Baseline: assure.DeriveBaseline(f)})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Switches) != 2 || len(rep.Fabrics) != 1 {
		t.Errorf("report = %d switches %d fabrics", len(rep.Switches), len(rep.Fabrics))
	}
}
