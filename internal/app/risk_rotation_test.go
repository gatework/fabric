package app

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/store/environment"
)

func rotateRiskBatches(t *testing.T, path string, at time.Time) {
	t.Helper()
	ctx := t.Context()
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	plan, err := environment.PreviewHistory(ctx, path, "lab", policy, at)
	if err != nil || plan.Candidates == 0 {
		t.Fatalf("expected retirement, got %d: %v", plan.Candidates, err)
	}
	backup := filepath.Join(t.TempDir(), "copy.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := environment.PruneHistory(ctx, path, "lab", backup, policy, at, plan.Digest); err != nil {
		t.Fatal(err)
	}
}

func TestDeferredRecoveryPinsInterveningFailure(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		run  int
	}{{"crossed", 5}, {"unknown", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := time.Now().UTC()
			start := now.AddDate(0, 0, -80)
			root := t.TempDir()
			path := vniClocks(t, root, "a", start, 1, 1, 2, false)
			vniClocks(t, root, "b", start, 3, 6, 7, false)
			vniClocks(t, root, "c", start, 4, tc.run, 8, true)
			vniClocks(t, root, "d", now.Add(-6*time.Minute), 2, 3, 4, true)
			scanBatch(t, path, "a")
			if s := scanBatch(t, path, "c"); s.Recovered != 0 {
				t.Fatalf("premature recovery: %d", s.Recovered)
			}
			held, _, err := environment.ListHolds(t.Context(), path, "lab", environment.Hold{Kind: "fabric_risk"}, 10, 0)
			if err != nil || len(held) != 2 {
				t.Fatalf("expected two clocks, got %d: %v", len(held), err)
			}
			for _, h := range held {
				if h.CollectionID != "b" {
					t.Errorf("pinned %s instead of newer failure b", h.CollectionID)
				}
			}
			rotateRiskBatches(t, path, now)
			if got := scanBatch(t, path, "d"); got.Recovered != 1 {
				t.Errorf("lost failure during rotation, recovered=%d", got.Recovered)
			}
		})
	}
}

func TestReopenedAfterReceiptRetirement(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	root := t.TempDir()
	at := now.Add(-10 * time.Minute)
	path := publish(t, root, "a", "Down", at, 1, true)
	publish(t, root, "b", "Up", at.Add(time.Minute), 1, true)
	scanBatch(t, path, "a")
	if got := scanBatch(t, path, "b"); got.Recovered != 1 {
		t.Fatal(got)
	}
	publish(t, root, "c", "Down", at.Add(2*time.Minute), 1, true)
	rotateRiskBatches(t, path, now.AddDate(0, 0, 80))
	if got := scanBatch(t, path, "c"); got.Reopened != 1 {
		t.Errorf("durable closure ignored after receipt rotation: reopened=%d", got.Reopened)
	}
}

func TestLateFailureDoesNotRegressActiveCounters(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	at := time.Now().UTC().Add(-10 * time.Minute)
	path := publish(t, root, "b", "Down", at.Add(2*time.Minute), 1, true)
	publish(t, root, "c", "Down", at.Add(3*time.Minute), 1, true)
	scanBatch(t, path, "b")
	scanBatch(t, path, "c")
	read := func() (stamp string, n int) {
		t.Helper()
		err := environment.Read(ctx, path, func(db *sql.DB) error {
			return db.QueryRowContext(ctx, "SELECT last_confirmed,consecutive FROM fabric_open_risks").Scan(&stamp, &n)
		})
		if err != nil {
			t.Fatal(err)
		}
		return stamp, n
	}
	last, previous := read()
	publish(t, root, "a", "Down", at, 1, true)
	scanBatch(t, path, "a")
	if got, n := read(); got != last || n != previous || n != 2 {
		t.Fatalf("active state %s/%d regressed to %s/%d", last, previous, got, n)
	}
}

func TestRolledBackScanHasNoOutcome(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-10 * time.Minute)
	path := publish(t, root, "a", "Down", at, 1, true)
	publish(t, root, "b", "Up", at.Add(time.Minute), 1, true)
	scanBatch(t, path, "a")
	updateScanDB(t, path, "CREATE TRIGGER reject_receipt BEFORE INSERT ON fabric_scans BEGIN SELECT RAISE(ABORT,'no receipt'); END")
	got, err := ScanRisk(t.Context(), path, "lab", "b", false)
	if err == nil || got.Collection != "b" || got.Recovered != 0 || got.ScannedAt != "" || len(got.Changes) != 0 || len(got.HistoricalChanges) != 0 {
		t.Errorf("rolled-back outcome escaped: %+v, %v", got, err)
	}
	updateScanDB(t, path, "DROP TRIGGER reject_receipt")
	if retry := scanBatch(t, path, "b"); retry.Recovered != 1 || retry.Reused {
		t.Fatal(retry)
	}
}
