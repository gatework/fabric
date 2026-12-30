package app

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestRulesUpgradePreservesEvidenceAndPriorEvaluation(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	const oldPolicy = "fabric.operational.v5"
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	m := member(t, 0, "Down", at, false)
	original, proofs, err := environment.AttestCommands(m.Receipt, m.Capture)
	if err != nil {
		t.Fatal(err)
	}
	m.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		sw := rebuildSwitch(ctx, environment.VerifiedMember{Member: original, Proofs: proofs})
		return indexSwitch(ctx, tx, id, &original, sw, proofs, oldPolicy, false)
	}
	c := environment.Collection{ID: "upgrade", Module: "fabric", Started: at, Finished: at, Devices: []environment.Member{m}}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "lab.sqlite")
	q := InsightRequest{Environment: "lab", Collection: c.ID}
	before, err := ReadInsight(ctx, path, "risk.evaluate", q)
	if err != nil || before.Policy != policyDigest(oldPolicy) || before.Evaluation != evaluationID(c.ID, oldPolicy) || len(before.Findings) != 2 {
		t.Fatal(before, err)
	}
	page := q
	page.Limit = 1
	originalPage, err := ReadInsight(ctx, path, "risk.evaluate", page)
	if err != nil || originalPage.NextCursor == "" {
		t.Fatal(err)
	}
	page.Cursor = originalPage.NextCursor
	scan, err := ScanRisk(ctx, path, "lab", "", true)
	if err != nil || scan.Evaluation == before.Evaluation || scan.Failures != 1 {
		t.Fatal(scan, err)
	}
	if _, err := ReadInsight(ctx, path, "risk.evaluate", page); !errors.Is(err, operator.ErrArguments) {
		t.Errorf("old page used with new evaluation: %v", err)
	}
	for _, id := range []string{before.Evaluation, scan.Evaluation} {
		q.Evaluation = id
		got, err := ReadInsight(ctx, path, "risk.evaluate", q)
		if err != nil || got.Evaluation != id || got.Policy == "" || (got.Policy == before.Policy) != (id == before.Evaluation) || len(got.Findings) != 2 || got.Evidence[0].ID != before.Evidence[0].ID {
			t.Fatal(got, err)
		}
	}
	q.Evaluation = ""
	got, err := ReadInsight(ctx, path, "nve.peer", q)
	if err != nil || len(got.Facts) != 2 || got.Evaluation != scan.Evaluation {
		t.Fatal(got, err)
	}
	_, err = environment.Outcomes(ctx, path, environment.CollectionRef{Environment: "lab", Module: "fabric", ID: c.ID})
	if !errors.Is(err, environment.ErrEvaluationRequired) {
		t.Fatal(err)
	}
	comparison, err := ReadInsight(ctx, path, "risk.compare", InsightRequest{Environment: "lab", Before: before.Evaluation, After: scan.Evaluation})
	if err != nil || len(comparison.Findings) != 2 || comparison.Findings[0].Reason != "policy_changed" {
		t.Fatal(comparison, err)
	}
}

func TestQueryCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(testCaller(t, "owner", false))
	cancel()
	_, err := ReadInsight(ctx, filepath.Join(t.TempDir(), "missing.sqlite"), "diagnose", InsightRequest{Environment: "lab", Collection: "frozen"})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestCompareContinuesAcrossMissingSubjects(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	path := publish(t, root, "larger", "Down", at, 3, true)
	publish(t, root, "smaller", "Up", at.Add(time.Second), 1, true)
	ctx := testCaller(t, "owner", false)
	q := InsightRequest{Environment: "lab", Before: evaluationID("larger", rules), After: evaluationID("smaller", rules), Limit: 1}
	seen := map[string]bool{}
	for n := range 5 {
		page, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil || len(page.Findings) != 1 {
			t.Fatal(page, err)
		}
		f := page.Findings[0]
		if seen[f.Subject.ID] || (n == 0 && f.Transition != "resolved") || (n > 0 && f.Transition != "incomparable") {
			t.Fatal(n, f)
		}
		if n == 0 {
			scoped := q
			scoped.Subject = f.Subject.ID
			scoped.Cursor = ""
			only, err := ReadInsight(ctx, path, "risk.compare", scoped)
			if err != nil || only.GapCount != 22 || len(only.Findings) != 1 || only.NextCursor != "" {
				t.Fatal("unrelated gaps on subject query", only.GapCount, err)
			}
		}
		seen[f.Subject.ID] = true
		q.Cursor = page.NextCursor
		if (n == 4) != (q.Cursor == "") {
			t.Fatal("bad terminal cursor", n)
		}
	}
}

func TestHealthyComparisonRequiresSameObjectsAndNewerClocks(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "operator", false)
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	root := t.TempDir()
	path := publish(t, root, "a", "Up", now, 2, true)
	for _, tc := range []struct {
		id      string
		n       int
		time    time.Time
		healthy bool
	}{
		{"equal", 2, now, false},
		{"later", 2, now.Add(time.Nanosecond), true},
		{"removed", 1, now.Add(time.Second), false},
		{"added", 3, now.Add(time.Second), false},
	} {
		publish(t, root, tc.id, "Up", tc.time, tc.n, true)
		q := InsightRequest{Environment: "lab", Before: evaluationID("a", rules), After: evaluationID(tc.id, rules)}
		page, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil || (len(page.Findings) == 0) != tc.healthy || page.Policy == "" || page.BeforePolicy != page.Policy {
			t.Fatalf("%s: %v %+v", tc.id, err, page)
		}
	}
}
