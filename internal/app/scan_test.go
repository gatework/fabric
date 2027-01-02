package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

func updateScanDB(t *testing.T, path, query string) {
	t.Helper()
	ctx := t.Context()
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, query); return err }); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluationDriftStopsReplay(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "actor", false)
	root := t.TempDir()
	now := time.Now().UTC().Add(-time.Minute)
	path := publish(t, root, "old", "Down", now.Add(-time.Minute), 1, true)
	publish(t, root, "new", "Down", now, 1, true)
	before, err := ScanRisk(ctx, path, "lab", "old", true)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ScanRisk(ctx, path, "lab", "new", false)
	if err != nil || after.Changes["persistent"] != 1 {
		t.Fatal(after, err)
	}
	updateScanDB(t, path, "UPDATE fabric_evaluations SET status='pass' WHERE collection_id='new' AND status='fail'")
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Fatal("drift passed verification")
	}
	for _, verify := range []bool{true, false} {
		if _, err := ScanRisk(ctx, path, "lab", "new", verify); err == nil {
			t.Fatal("archived result reused with corrupt evidence")
		}
	}
	for action, q := range map[string]InsightRequest{
		"risk.list":    {Environment: "lab", Collection: "new"},
		"risk.compare": {Environment: "lab", Before: before.Evaluation, After: after.Evaluation},
	} {
		if _, err := ReadInsight(ctx, path, action, q); !errors.Is(err, errEvaluationMismatch) {
			t.Fatalf("%s accepted drift: %v", action, err)
		}
	}
	fixed, err := RebuildRisk(ctx, path, "lab", "new", true)
	if err != nil || fixed.Evaluation != after.Evaluation || fixed.Failures != 1 || fixed.Changes["persistent"] != 1 {
		t.Fatal(fixed, err)
	}
	updateScanDB(t, path, "DELETE FROM fabric_evaluations WHERE collection_id='new'")
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Fatal("missing rows passed verification")
	}
	if _, err := RebuildRisk(ctx, path, "lab", "new", true); err != nil {
		t.Fatal(err)
	}
	updateScanDB(t, path, "UPDATE private_evaluations SET status='pass' WHERE collection_id='new' AND status='fail'")
	if _, err := RebuildRisk(ctx, path, "lab", "new", true); err == nil {
		t.Fatal("replaced frozen outcome during repair")
	}
}

func TestLateScanInvalidatesHistoryBackup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	now := time.Now().UTC()
	path := publish(t, root, "previous", "Down", now.AddDate(0, 0, -91), 1, true)
	publish(t, root, "old", "Down", now.AddDate(0, 0, -90), 1, true)
	publish(t, root, "new", "Up", now, 1, true)
	first, err := ScanRisk(ctx, path, "lab", "previous", false)
	if err != nil {
		t.Fatal(err)
	}
	p := environment.Retention{Modules: []string{"fabric"}, FullDays: 7, DailyDays: 30}
	pre, err := environment.PreviewHistory(ctx, path, "lab", p, now)
	if err != nil || pre.Candidates != 1 || pre.Held != 1 {
		t.Fatal(pre, err)
	}
	backup := filepath.Join(root, "before.sqlite")
	if _, err := environment.WriteExport(ctx, path, backup, "", true); err != nil {
		t.Fatal(err)
	}
	scan, err := ScanRisk(ctx, path, "lab", "old", false)
	if err != nil || scan.Changes["persistent"] != 1 {
		t.Fatal(scan, err)
	}
	after, err := environment.PreviewHistory(ctx, path, "lab", p, now)
	if err != nil || pre.Digest == after.Digest {
		t.Fatal(after, err)
	}
	for _, s := range []environment.HistorySummary{pre, after} {
		if deleted, err := environment.PruneHistory(ctx, path, "lab", backup, p, now, s.Digest); !errors.Is(err, environment.ErrGenerationChanged) || deleted.Removed != 0 {
			t.Fatal(deleted, err)
		}
	}
	backup = filepath.Join(root, "after.sqlite")
	if _, err := environment.WriteExport(ctx, path, backup, "", true); err != nil {
		t.Fatal(err)
	}
	if removed, err := environment.PruneHistory(ctx, path, "lab", backup, p, now, after.Digest); err != nil || removed.Removed != 1 || removed.Held != 1 {
		t.Fatal(removed, err)
	}
	if saved, err := ScanRisk(ctx, backup, "lab", "old", true); err != nil || !saved.Reused || saved.Previous != first.Evaluation || saved.Changes["persistent"] != 1 {
		t.Fatal(saved, err)
	}
}

func TestQuarantineAllowsNewEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	now := time.Now().UTC()
	d := device.Device{ID: "legacy", Mgmt: netip.MustParseAddr("192.0.2.2"), Platform: "unsupported"}
	m := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}
	if err := environment.Publish(ctx, root, "lab", environment.Collection{ID: "bad", Module: "fabric", Started: now.Add(-time.Hour), Finished: now.Add(-time.Hour), Devices: []environment.Member{m}}); err != nil {
		t.Fatal(err)
	}
	path := publish(t, root, "new", "Up", now, 1, true)
	if result, err := ScanRisk(ctx, path, "lab", "", false); err != nil || result.Collection != "new" || result.Deferred != 1 || result.NextRetry == "" {
		t.Fatal(result, err)
	}
	if result, err := ScanRisk(ctx, path, "lab", "", true); err != nil || !result.Reused || result.Deferred != 1 {
		t.Fatal(result, err)
	}
	if _, err := ScanRisk(ctx, path, "lab", "bad", false); !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatal(err)
	}
	if err := environment.Read(ctx, path, func(db *sql.DB) error {
		var attempts int
		if err := db.QueryRowContext(ctx, "SELECT attempts FROM fabric_scan_failures WHERE collection_id='bad' AND code='replay_unavailable'").Scan(&attempts); err != nil {
			return err
		}
		if attempts != 1 {
			t.Fatalf("backoff ignored: %d", attempts)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalRecoveryAndRecurrence(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "actor", false)
	root := t.TempDir()
	now := time.Now().UTC()
	at := now.Add(-72 * time.Hour)
	path := publish(t, root, "old", "Down", at, 1, true)
	publish(t, root, "later", "Up", at.Add(time.Minute), 1, true)
	scan := func(id string) ScanResult {
		t.Helper()
		s, err := ScanRisk(ctx, path, "lab", "", false)
		if err != nil || s.Collection != id {
			t.Fatal(s, err)
		}
		return s
	}
	a, b := scan("old"), scan("later")
	if b.Changes["resolved"] != 0 || b.HistoricalChanges["resolved"] != 1 || b.StaleEvidence != 1 || b.Recovered != 0 {
		t.Fatal(b)
	}
	p, err := ReadInsight(ctx, path, "risk.compare", InsightRequest{Environment: "lab", Before: a.Evaluation, After: b.Evaluation})
	if err != nil || len(p.Findings) != 1 || p.Findings[0].Transition != "incomparable" || p.Findings[0].Historical != "resolved" || p.Findings[0].Reason != "stale_evidence" {
		t.Fatal(p, err)
	}
	publish(t, root, "fresh", "Up", now.Add(-3*time.Minute), 1, true)
	if s := scan("fresh"); s.Recovered != 1 {
		t.Fatal(s)
	}
	publish(t, root, "again", "Down", now.Add(-2*time.Minute), 1, true)
	if s := scan("again"); s.Reopened != 1 {
		t.Fatal(s)
	}
	publish(t, root, "still", "Down", now.Add(-time.Minute), 1, true)
	if s := scan("still"); s.Changes["persistent"] != 1 {
		t.Fatal(s)
	}
	if err := environment.Read(ctx, path, func(db *sql.DB) error {
		var starts, confirmations, recurrences int
		if err := db.QueryRowContext(ctx, `SELECT count(distinct first_seen),max(consecutive),max(recurrences)
		FROM fabric_risk_history WHERE proof<>''`).Scan(&starts, &confirmations, &recurrences); err != nil {
			return err
		}
		if starts != 1 || confirmations != 2 || recurrences != 1 {
			t.Fatalf("lifecycle: %d %d %d", starts, confirmations, recurrences)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOlderProjectionRequiresExplicitRebuild(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{"fabric.operational.v1", "fabric.operational.v2"} {
		t.Run(policy, func(t *testing.T) {
			t.Parallel()
			testRebuildOldPolicy(t, policy)
		})
	}
}

func testRebuildOldPolicy(t *testing.T, oldPolicy string) {
	t.Helper()
	ctx := t.Context()
	root := t.TempDir()
	start := time.Now().UTC().Add(-time.Minute)
	m := member(t, 0, "Down", start, false)
	original, proofs, err := environment.AttestCommands(m.Receipt, m.Capture)
	if err != nil {
		t.Fatal(err)
	}
	m.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		sw := rebuildSwitch(ctx, environment.VerifiedMember{Member: original, Proofs: proofs})
		return indexSwitch(ctx, tx, id, &original, sw, proofs, oldPolicy, false)
	}
	c := environment.Collection{ID: "old", Module: "fabric", Started: start, Finished: start, Devices: []environment.Member{m}}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "lab.sqlite")
	if oldPolicy == "fabric.operational.v1" {
		updateScanDB(t, path, `UPDATE fabric_batches SET version=1; DELETE FROM fabric_index_versions;`)
	} else {
		// A v2 archive already has a binding but predates the evidence table.
		updateScanDB(t, path, `UPDATE fabric_batches SET version=2;
            DELETE FROM private_history_views WHERE name IN ('fabric_scale_errors_v4','fabric_scale_errors_v5','fabric_scale_errors_v6');
            DROP VIEW fabric_scale_errors_v6;
            DROP VIEW fabric_scale_errors_v5;
            DROP VIEW fabric_scale_errors_v4;
            DROP VIEW private_evaluation_rows;
            DROP TABLE private_evaluation_evidence;`)
		updateScanDB(t, path, "UPDATE fabric_evaluations SET status='pass' WHERE status='fail'")
		if _, err := RebuildRisk(ctx, path, "lab", "old", true); !errors.Is(err, errEvaluationMismatch) {
			t.Fatalf("retired corrupt index: %v", err)
		}
		updateScanDB(t, path, `UPDATE fabric_evaluations AS f SET status=(
            SELECT status FROM private_evaluations p WHERE p.evaluation_id=f.evaluation_id
              AND p.subject=f.subject AND p.rule=f.rule)`)
	}
	if _, err := ScanRisk(ctx, path, "lab", "old", false); err == nil {
		t.Fatal("implicit projection upgrade")
	}
	backup := filepath.Join(root, "rollback.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	s, err := RebuildRisk(ctx, path, "lab", "old", true)
	if err != nil || s.Evaluation != evaluationID("old", rules) || s.Failures != 1 {
		t.Fatal(s, err)
	}
	ref := environment.CollectionRef{Environment: "lab", Module: "fabric", ID: "old"}
	old, err := environment.EvaluatedOutcomes(ctx, path, ref, evaluationID(c.ID, oldPolicy), nil)
	if err != nil || len(old) != 2 {
		t.Fatal("original assessment lost", err)
	}
	if replay, err := RebuildRisk(ctx, path, "lab", "old", true); err != nil || !replay.Reused || replay.Evaluation != s.Evaluation {
		t.Fatalf("repeated rebuild: %+v, %v", replay, err)
	}
	verifyOldBackup(t, backup, ref, evaluationID(c.ID, oldPolicy))
	updateScanDB(t, path, "UPDATE fabric_retired_versions SET outcomes=outcomes+1")
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Fatal("retired assessment missing or unverified")
	}
}

func verifyOldBackup(t *testing.T, path string, ref environment.CollectionRef, evaluation string) {
	t.Helper()
	ctx := t.Context()
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
	if err := environment.Read(ctx, path, func(db *sql.DB) error {
		var rollback bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(
            SELECT 1 FROM fabric_batches b JOIN fabric_evaluations f USING(collection_id,evaluation_id)
            WHERE b.collection_id=? AND b.version IN (1,2) AND b.evaluation_id=? AND f.status='fail')`, ref.ID, evaluation).Scan(&rollback)
		if err == nil && !rollback {
			t.Error("old projection was not in the snapshot")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestScanDuringStreamPreparation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := publish(t, t.TempDir(), "fixed", "Down", time.Now().UTC(), 1, true)
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Now().UTC()
	sample := member(t, 2, "Up", at, true)
	c := environment.Collection{ID: "stream", Module: "fabric", Started: at, Finished: at}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})).With("request_id", "synthetic")
	ctx, finish := TraceIndex(WithRiskLogger(ctx, logger))
	err = db.SaveStream(ctx, c, func(yield func(environment.Member, error) bool) {
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := ScanRisk(short, path, "lab", "fixed", false); err != nil {
			yield(environment.Member{}, err)
			return
		}
		yield(sample, nil)
	})
	finish()
	if err != nil {
		t.Fatal(err)
	}
	if after, err := ScanRisk(ctx, path, "lab", "fixed", false); err != nil || !after.Reused {
		t.Fatal(after, err)
	}
	for _, want := range []string{"synthetic", "db_wait_us", "index_us", "rules_us", "reused"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("missing %q", want)
		}
	}
	for _, private := range []string{path, "fixed", "SECRET-HOST", "leaf-", "192.0.2.", "nve1"} {
		if strings.Contains(logs.String(), private) {
			t.Fatal("private diagnostic")
		}
	}
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
}

func TestMemberPolicyRescanPreservesFrozenEvidence(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	at := time.Now().UTC().Add(-time.Minute)
	m := serviceCapture(t, at, "  vn-segment 10100\n", "10100", "Po100")
	const previousRules = "fabric.operational.v4"
	m.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		return indexSwitch(ctx, tx, id, &m.Member, rebuildSwitch(ctx, m), m.Proofs, previousRules, false)
	}
	c := environment.Collection{ID: "old", Module: "fabric", Started: at, Finished: at, Devices: []environment.Member{m.Member}}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	previous := evaluationID(c.ID, previousRules)
	verify := func(evaluation string, n int) {
		t.Helper()
		page, err := ReadInsight(ctx, path, "risk.evaluate", InsightRequest{Environment: "lab", Collection: c.ID, Rule: "fabric.vpc_member_degraded", Evaluation: evaluation})
		if err != nil || len(page.Findings) != 1 || page.Findings[0].Verdict != "pass" || len(page.Findings[0].EvidenceIDs) != n {
			t.Fatalf("evaluation %s expected %d proofs, got %+v, %v", evaluation, n, page.Findings, err)
		}
	}
	verify(previous, 1)
	scan, err := ScanRisk(ctx, path, "lab", c.ID, true)
	if err != nil || scan.Evaluation == previous || scan.Reused || scan.Previous != "" {
		t.Fatalf("expected independent evaluation: %+v, %v", scan, err)
	}
	verify(previous, 1)
	verify(scan.Evaluation, 2)
	if replay, err := ScanRisk(ctx, path, "lab", c.ID, true); err != nil || !replay.Reused || replay.Evaluation != scan.Evaluation {
		t.Fatalf("duplicate scan: %+v, %v", replay, err)
	}
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
}
