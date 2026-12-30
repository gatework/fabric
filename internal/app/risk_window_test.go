package app

import (
	"bytes"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// The configuration can be reused independently of the runtime table.
func vniClocks(t *testing.T, root, id string, start time.Time, cfg, run, finished int, healthy bool) string {
	t.Helper()
	at := func(n int) time.Time { return start.Add(time.Duration(n) * time.Minute) }
	// Isolate this rule from unrelated configuration findings.
	var config strings.Builder
	for line := range strings.Lines(domainRead(t, "leaf.cfg")) {
		if !strings.HasPrefix(line, "snmp-server ") {
			config.WriteString(line)
		}
	}
	tables := []domainTable{{device.DimConfig, config.String()}}
	if run != 0 {
		text := strings.ReplaceAll(domainRead(t, "nve_vni.txt"), "Down", "Up")
		if healthy {
			text += "nve1 10200 UnicastBGP Up CP L2 [200] SA\n"
		}
		tables = append(tables, domainTable{device.DimNVEVNIs, text})
	}
	clocks := map[evidence.Dimension]time.Time{device.DimConfig: at(cfg), device.DimNVEVNIs: at(run)}
	return domainPublish(t, root, id, at(finished), domainMemberClocks(t, 1, at(finished), clocks, tables...))
}

func scanBatch(t *testing.T, path, id string) ScanResult {
	t.Helper()
	s, err := ScanRisk(t.Context(), path, "lab", id, true)
	if err != nil {
		t.Fatal(id, err)
	}
	return s
}

func TestCrossedFailureClocks(t *testing.T) {
	for _, gap := range []bool{false, true} {
		t.Run(map[bool]string{false: "adjacent", true: "unknown"}[gap], func(t *testing.T) {
			root := t.TempDir()
			at := time.Now().UTC().Add(-13 * time.Minute)
			path := vniClocks(t, root, "a", at, 1, 3, 4, false)
			vniClocks(t, root, "b", at, 1, 6, 7, false)
			if gap {
				vniClocks(t, root, "gap", at, 2, 0, 8, false)
			}
			vniClocks(t, root, "c", at, 2, 5, 9, true)
			vniClocks(t, root, "d", at, 4, 8, 10, true)
			// Comparing two unscanned evaluations must not write a scan.
			compare := func(after string) Finding {
				p := domainQuery(t, path, "risk.compare", InsightRequest{Before: evaluationID("a", rules), After: evaluationID(after, rules), Rule: string(check.RuleVNINotOperational), VNI: 10200})
				if len(p.Findings) != 1 {
					t.Fatalf("comparison %s: %+v", after, p)
				}
				return p.Findings[0]
			}
			if f := compare("c"); f.Transition != "incomparable" || f.Historical != "resolved" {
				t.Errorf("pair ignored intervening failure: %s/%s", f.Transition, f.Historical)
			}
			if f := compare("d"); f.Transition != "resolved" {
				t.Errorf("new proof refused: %+v", f)
			}
			scanBatch(t, path, "a")
			scanBatch(t, path, "b")
			if gap {
				scanBatch(t, path, "gap")
			}
			if c := scanBatch(t, path, "c"); c.Recovered != 0 {
				t.Errorf("older runtime recovered %d risks", c.Recovered)
			}
			if d := scanBatch(t, path, "d"); d.Recovered != 1 {
				t.Errorf("fresh recovery count %d", d.Recovered)
			}
			if d := scanBatch(t, path, "d"); !d.Reused || d.Recovered != 1 {
				t.Error("replay changed receipt")
			}
			if err := environment.Read(t.Context(), path, func(db *sql.DB) error {
				var n int
				err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM fabric_risk_history WHERE recovered_at<>'' AND collection_id='c'").Scan(&n)
				if n != 0 {
					t.Errorf("unexpected recoveries at c: %d", n)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFailureHoldHandoffAndRollback(t *testing.T) {
	root := t.TempDir()
	at := time.Now().UTC().Add(-14 * time.Minute)
	path := vniClocks(t, root, "a", at, 1, 3, 4, false)
	vniClocks(t, root, "b", at, 1, 6, 7, false)

	vniClocks(t, root, "early", at, 4, 5, 6, true)
	vniClocks(t, root, "final", at, 5, 8, 10, true)
	holds := func(want ...string) {
		t.Helper()
		rows, more, err := environment.ListHolds(t.Context(), path, "lab", environment.Hold{Kind: "fabric_risk"}, 100, 0)
		if err != nil || more || len(rows) != len(want) {
			t.Fatalf("holds %d expected %d: %v", len(rows), len(want), err)
		}
		for i, h := range rows {
			if h.CollectionID != want[i] {
				t.Errorf("hold %d: source %s expected %s", i, h.CollectionID, want[i])
			}
		}
	}
	scanBatch(t, path, "a")
	holds("a", "a")
	scanBatch(t, path, "b")
	holds("a", "b")
	vniClocks(t, root, "late", at, 3, 4, 6, false)
	scanBatch(t, path, "late")
	holds("b", "late")
	if s := scanBatch(t, path, "early"); s.Recovered != 0 {
		t.Fatal("late pass closed newer failure")
	}
	holds("b", "late")
	updateScanDB(t, path, `CREATE TRIGGER abort_scan BEFORE INSERT ON fabric_scans BEGIN SELECT RAISE(ABORT,'test rollback'); END`)
	if _, err := ScanRisk(t.Context(), path, "lab", "final", false); err == nil {
		t.Fatal("fault ignored")
	}
	holds("b", "late")
	updateScanDB(t, path, "DROP TRIGGER abort_scan")
	if s := scanBatch(t, path, "final"); s.Recovered != 1 {
		t.Fatal(s)
	}
	holds()
	vniClocks(t, root, "late-closed", at, 2, 5, 8, false)
	if s := scanBatch(t, path, "late-closed"); s.Reopened != 0 {
		t.Fatal("late failure rewrote closed episode")
	}
	holds()
}

func TestUnscannedRetiredFailureBlocksRecovery(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	past := now.AddDate(0, 0, -80)
	path := publish(t, root, "held", "Down", past, 1, true)
	publish(t, root, "lost", "Down", past.Add(time.Minute), 1, true)
	publish(t, root, "after", "Up", now, 1, true)
	scanBatch(t, path, "held")
	ctx := t.Context()
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	plan, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || plan.Candidates != 1 {
		t.Fatal(err, plan)
	}
	backup := filepath.Join(root, "before.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := environment.PruneHistory(ctx, path, "lab", backup, policy, now, plan.Digest); err != nil {
		t.Fatal(err)
	}
	q := InsightRequest{Before: evaluationID("held", rules), After: evaluationID("after", rules)}
	page := domainQuery(t, path, "risk.compare", q)
	if len(page.Findings) != 1 || page.Findings[0].Historical != "resolved" || page.Findings[0].Transition != "incomparable" {
		t.Error("lost proof was treated as no failure")
	}
	if s := scanBatch(t, path, "after"); s.Recovered != 0 || s.Changes["resolved"] != 0 || s.HistoricalChanges["resolved"] != 1 {
		t.Fatal("lost proof authorized closure", s)
	}
}

func TestFailureClockHoldCannotBeDetached(t *testing.T) {
	root := t.TempDir()
	path := publish(t, root, "bad", "Down", time.Now().UTC(), 1, true)
	scanBatch(t, path, "bad")
	ctx := t.Context()
	holds, _, err := environment.ListHolds(ctx, path, "lab", environment.Hold{Kind: "fabric_risk"}, 10, 0)
	if err != nil || len(holds) != 1 {
		t.Fatal(err, len(holds))
	}
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	err = db.SetHolds(ctx, holds, false)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil {
		t.Fatal("manual release of a live clock succeeded")
	}
	updateScanDB(t, path, `UPDATE fabric_failure_clocks SET observed_at=''`)
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Fatal("lost clock passed verification")
	}
}

func TestDirtyIntermediateFailureCannotDisappear(t *testing.T) {
	root := t.TempDir()
	at := time.Now().UTC().Add(-12 * time.Minute)
	path := vniClocks(t, root, "a", at, 1, 3, 4, false)
	vniClocks(t, root, "b", at, 1, 6, 7, false)
	vniClocks(t, root, "c", at, 2, 5, 9, true)
	scanBatch(t, path, "a")
	// A corrupted intermediate evaluation is outside either explicitly
	// selected receipt. Its removal must not make the two sides comparable.
	updateScanDB(t, path, `UPDATE private_evaluations SET status='unknown' WHERE collection_id='b' AND status='fail'`)
	q := InsightRequest{Before: evaluationID("a", rules), After: evaluationID("c", rules), Rule: string(check.RuleVNINotOperational)}
	page := domainQuery(t, path, "risk.compare", q)
	if len(page.Findings) != 1 || page.Findings[0].Transition != "incomparable" {
		t.Error("an intervening failure disappeared")
	}
	if s, err := ScanRisk(t.Context(), path, "lab", "c", false); err == nil && s.Recovered != 0 {
		t.Error("a dirty evaluation authorized closure")
	}
}

func TestScaleFailureClocksRemainIndependent(t *testing.T) {
	now := time.Now().UTC()
	proof := func(dim string, age int) assess.Proof {
		return assess.Proof{Dimension: dim, ObservationID: dim, Quality: "complete", ObservedAt: now.Add(-time.Duration(age) * time.Minute)}
	}
	var w failureWindow
	o := assess.Observation{ObservedAt: now.Add(-8 * time.Minute), ObservationID: "cfg", Evidence: []assess.Proof{proof("interfaces", 5), proof("cdp", 7)}}
	w.add(o, "a", "eval-a", "")
	o.Evidence = []assess.Proof{proof("cdp", 3), proof("interfaces", 6)}
	w.add(o, "b", "eval-b", "")
	o.ObservedAt = now
	o.Evidence = []assess.Proof{proof("interfaces", 4), proof("cdp", 4)}
	if w.veto(&o) != "evidence_not_advanced" {
		t.Fatal("missed crossed dependency")
	}
	o.Evidence[1] = proof("cdp", 2)
	if got := w.veto(&o); got != "" {
		t.Fatal(got)
	}
	o.Evidence = o.Evidence[:1]
	if w.veto(&o) == "" {
		t.Fatal("missing dependency accepted")
	}
}

func TestClockSourcesSurviveOriginalFailureRotation(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	at := now.AddDate(0, 0, -80)
	path := vniClocks(t, root, "a", at, 2, 2, 3, false)
	vniClocks(t, root, "b", at, 2, 4, 5, false)
	vniClocks(t, root, "c", at, 5, 2, 6, false)
	vniClocks(t, root, "d", now.Add(-6*time.Minute), 1, 2, 3, true)
	for _, id := range []string{"a", "b", "c"} {
		scanBatch(t, path, id)
	}
	ctx := t.Context()
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	plan, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || plan.Candidates != 1 || plan.Held != 2 {
		t.Fatal(err, plan)
	}
	backup := filepath.Join(root, "before.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := environment.PruneHistory(ctx, path, "lab", backup, policy, now, plan.Digest); err != nil {
		t.Fatal(err)
	}
	if s := scanBatch(t, path, "d"); s.Recovered != 1 {
		t.Error("fresh proof blocked despite both maxima pinned", s)
	}
}

func TestComparisonCutoffAndScanOrder(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC().Add(-10 * time.Minute)
	path := publish(t, root, "a", "Down", now, 1, true)
	publish(t, root, "b", "Up", now.Add(time.Minute), 1, true)
	publish(t, root, "c", "Up", now.Add(2*time.Minute), 1, true)
	q := InsightRequest{Before: evaluationID("a", rules), After: evaluationID("c", rules)}
	compare := func() {
		t.Helper()
		if p := domainQuery(t, path, "risk.compare", q); len(p.Findings) != 1 || p.Findings[0].Transition != "resolved" {
			t.Fatal(p.Findings)
		}
	}
	compare()
	scanBatch(t, path, "a")
	scanBatch(t, path, "b")
	scanBatch(t, path, "c")
	compare()
	publish(t, root, "d", "Down", now.Add(3*time.Minute), 1, true)
	publish(t, root, "e", "Up", now.Add(4*time.Minute), 1, true)
	publish(t, root, "f", "Down", now.Add(5*time.Minute), 1, true)
	scanBatch(t, path, "d")
	if s := scanBatch(t, path, "e"); s.Recovered != 0 {
		t.Fatal("later known failure ignored")
	}
	q.Before, q.After = evaluationID("d", rules), evaluationID("e", rules)
	compare()
}

func TestAutomaticScanSkipsLegacyWithoutRewriting(t *testing.T) {
	root := t.TempDir()
	path := memberArchive(t, root, "fabric.operational.v5")
	updateScanDB(t, path, "UPDATE fabric_batches SET version=4")
	publish(t, root, "new", "Down", time.Now().UTC(), 1, true)
	var log bytes.Buffer
	ctx := WithRiskLogger(t.Context(), slog.New(slog.NewJSONHandler(&log, nil)))
	latest, err := ScanRisk(ctx, path, "lab", "", false)
	if err != nil || latest.Collection != "new" || latest.Deferred != 0 || !strings.Contains(log.String(), "migration_required") {
		t.Fatalf("legacy queue %v %v", latest, err)
	}
	if _, err := ScanRisk(ctx, path, "lab", "old", false); err == nil {
		t.Error("implicit upgrade")
	}
	if idle, err := ScanRisk(ctx, path, "lab", "", false); err != nil || !idle.Reused || idle.Collection != "" || idle.Deferred != 0 {
		t.Fatalf("unexpected retries %v %v", idle, err)
	}
}

func TestRecurrenceComparison(t *testing.T) {
	root := t.TempDir()
	at := time.Now().UTC().Add(-13 * time.Minute)
	path := vniClocks(t, root, "a", at, 5, 5, 6, false)
	vniClocks(t, root, "b", at, 6, 6, 7, true)
	scanBatch(t, path, "a")
	if s := scanBatch(t, path, "b"); s.Recovered != 1 {
		t.Fatal(s)
	}
	vniClocks(t, root, "c", at, 2, 2, 8, false)
	vniClocks(t, root, "d", at, 3, 3, 9, true)
	s := scanBatch(t, path, "c")
	if s.Reopened != 1 {
		t.Fatal(s)
	}
	q := InsightRequest{Before: evaluationID("c", rules), After: evaluationID("d", rules), Rule: "fabric.vni_not_operational", VNI: 10200}
	f0 := domainQuery(t, path, "risk.compare", q).Findings[0]
	s = scanBatch(t, path, "d")
	f1 := domainQuery(t, path, "risk.compare", q).Findings[0]
	if f0.Transition != "resolved" || s.Recovered != 1 || f0.Transition != f1.Transition {
		t.Errorf("same evidence changed comparison %s/%s -> %s/%s (%s) scan recovered=%d", f0.Transition, f0.Historical, f1.Transition, f1.Historical, f1.Reason, s.Recovered)
	}
}

func TestMultipleCuts(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	at := now.Add(-9 * time.Minute)
	path := publish(t, root, "a", "Down", at, 1, true)
	publish(t, root, "b", "Down", at.Add(time.Minute), 1, true)
	publish(t, root, "c", "Up", at.Add(2*time.Minute), 1, true)
	scanBatch(t, path, "a")
	if s := scanBatch(t, path, "c"); s.Recovered != 1 {
		t.Fatal(s)
	}
	publish(t, root, "d", "Down", at.Add(3*time.Minute), 1, true)
	publish(t, root, "e", "Down", at.Add(4*time.Minute), 1, true)
	publish(t, root, "f", "Up", at.Add(5*time.Minute), 1, true)
	if s := scanBatch(t, path, "d"); s.Reopened != 1 {
		t.Fatal(s)
	}
	ctx := t.Context()
	horizon := now.AddDate(0, 0, 80)
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	plan, err := environment.PreviewHistory(ctx, path, "lab", policy, horizon)
	if err != nil || plan.Candidates != 4 {
		t.Fatal(err, plan)
	}
	backup := filepath.Join(root, "before.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := environment.PruneHistory(ctx, path, "lab", backup, policy, horizon, plan.Digest); err != nil {
		t.Fatal(err)
	}
	q := InsightRequest{Before: evaluationID("d", rules), After: evaluationID("f", rules)}
	if f := domainQuery(t, path, "risk.compare", q).Findings[0]; f.Transition == "resolved" {
		t.Error("unscanned cut E missing in comparison")
	}
	if s := scanBatch(t, path, "f"); s.Recovered != 0 {
		t.Error("unscanned cut E lost; wrongly recovered", s)
	}
}

func TestLateFailureAfterRetention(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	at := now.AddDate(0, 0, -80)
	path := vniClocks(t, root, "a", at, 2, 2, 3, false)
	vniClocks(t, root, "b", at, 4, 4, 5, false)
	vniClocks(t, root, "c", at, 2, 2, 6, false)
	vniClocks(t, root, "d", now.Add(-6*time.Minute), 1, 2, 3, true)
	for _, id := range []string{"a", "c"} {
		scanBatch(t, path, id)
	}
	ctx := t.Context()
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	plan, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || plan.Candidates != 2 {
		t.Fatal(err, plan)
	}
	backup := filepath.Join(root, "before.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := environment.PruneHistory(ctx, path, "lab", backup, policy, now, plan.Digest); err != nil {
		t.Fatal(err)
	}

	vniClocks(t, root, "b2", at, 5, 5, 7, false)
	if s := scanBatch(t, path, "d"); s.Recovered != 1 {
		t.Error("fresh proof blocked despite both maxima pinned", s)
	}

}

func TestRetiredIntermediateRequiresProofAtComparisonCutoff(t *testing.T) {
	root := t.TempDir()
	ctx := t.Context()
	at := time.Now().UTC().Add(-13 * time.Minute)
	path := vniClocks(t, root, "a", at, 1, 1, 2, false)
	vniClocks(t, root, "b", at, 3, 6, 7, false)
	vniClocks(t, root, "c", at, 4, 4, 8, true)
	vniClocks(t, root, "d", at, 5, 8, 9, false)
	for _, id := range []string{"a", "b", "d"} {
		scanBatch(t, path, id)
	}
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	err = db.SetHolds(ctx, []environment.Hold{{Kind: "plan", Owner: "comparison", CollectionID: "a"}, {Kind: "plan", Owner: "comparison", CollectionID: "c"}}, true)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	q := InsightRequest{Before: evaluationID("a", rules), After: evaluationID("c", rules), Rule: string(check.RuleVNINotOperational), VNI: 10200}
	compare := func() {
		t.Helper()
		got := domainQuery(t, path, "risk.compare", q)
		if len(got.Findings) != 1 || got.Findings[0].Historical != "resolved" || got.Findings[0].Transition != "incomparable" {
			t.Errorf("missing intermediate failure before cutoff was ignored: %+v", got.Findings)
		}
	}
	compare()
	horizon := at.AddDate(0, 0, 90)
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	plan, err := environment.PreviewHistory(ctx, path, "lab", policy, horizon)
	if err != nil || plan.Candidates != 1 {
		t.Fatal(err, plan)
	}
	backup := filepath.Join(root, "before.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := environment.PruneHistory(ctx, path, "lab", backup, policy, horizon, plan.Digest); err != nil {
		t.Fatal(err)
	}
	compare()
	vniClocks(t, root, "e", at, 10, 10, 11, true)
	if s := scanBatch(t, path, "e"); s.Recovered != 1 {
		t.Fatal(s)
	}
	compare()
}
