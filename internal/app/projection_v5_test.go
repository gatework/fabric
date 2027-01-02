package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestRebuildInvalidatesOnlyAffectedRiskCursors(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	root := t.TempDir()
	now := time.Now().UTC().Add(-3 * time.Minute)
	path := publish(t, root, "a", "Down", now, 3, true)
	publish(t, root, "b", "Down", now.Add(time.Minute), 2, true)
	list := func(id string) InsightRequest {
		q := InsightRequest{Environment: "lab", Collection: id, Limit: 1}
		p, err := ReadInsight(ctx, path, "risk.list", q)
		if err != nil {
			t.Fatal(err)
		}
		q.Cursor = p.NextCursor
		if q.Cursor == "" {
			t.Fatal("missing list cursor")
		}
		return q
	}
	a, b := list("a"), list("b")
	compare := func() InsightRequest {
		q := InsightRequest{Environment: "lab", Before: evaluationID("a", rules), After: evaluationID("b", rules), Limit: 1}
		p, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil {
			t.Fatal(err)
		}
		q.Cursor = p.NextCursor
		if q.Cursor == "" {
			t.Fatal("missing comparison cursor")
		}
		return q
	}
	for _, id := range []string{"a", "b"} {
		q := compare()
		last, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil || last.NextCursor == "" {
			t.Fatalf("missing old-only cursor: %v", err)
		}
		missing := q
		missing.Cursor = last.NextCursor
		if _, err := RebuildRisk(ctx, path, "lab", id, true); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadInsight(ctx, path, "risk.compare", q); !errors.Is(err, op.ErrArguments) {
			t.Errorf("comparison cursor survived %s rebuild: %v", id, err)
		}
		if _, err := ReadInsight(ctx, path, "risk.compare", missing); !errors.Is(err, op.ErrArguments) {
			t.Errorf("old-only cursor survived %s rebuild: %v", id, err)
		}
		if id == "a" {
			if _, err := ReadInsight(ctx, path, "risk.list", a); !errors.Is(err, op.ErrArguments) {
				t.Errorf("list cursor survived rebuild: %v", err)
			}
			if _, err := ReadInsight(ctx, path, "risk.list", b); err != nil {
				t.Fatalf("unrelated cursor invalidated: %v", err)
			}
		}
	}
}

func TestMissingMemberClockCannotSeal(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	path := memberArchive(t, t.TempDir(), rules)
	if _, err := ScanRisk(ctx, path, "lab", "old", true); err != nil {
		t.Fatal(err)
	}
	updateScanDB(t, path, "UPDATE private_evaluations SET supporting_at='' WHERE rule='fabric.vpc_member_degraded'")
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Error("missing clock passed history verification")
	}
	q := InsightRequest{Environment: "lab", Collection: "old"}
	if _, err := ReadInsight(ctx, path, "risk.evaluate", q); !errors.Is(err, errEvaluationMismatch) {
		t.Errorf("missing clock passed read: %v", err)
	}
	if _, err := ScanRisk(ctx, path, "lab", "old", false); !errors.Is(err, errEvaluationMismatch) {
		t.Errorf("missing clock passed scan: %v", err)
	}
	if _, err := RebuildRisk(ctx, path, "lab", "old", true); !errors.Is(err, errEvaluationMismatch) {
		t.Errorf("missing clock passed rebuild: %v", err)
	}
	if err := environment.Read(ctx, path, func(db *sql.DB) error {
		var dirty bool
		if err := db.QueryRowContext(ctx, "SELECT dirty FROM fabric_index_versions WHERE collection_id='old'").Scan(&dirty); err != nil {
			return err
		}
		if !dirty {
			t.Error("failed rebuild cleared the seal guard")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalProjectionV4(t *testing.T) {
	for _, tc := range []struct {
		version, id string
		proofs      int
	}{
		{"fabric.operational.v4", "e7fc28ebf11d8a67558ca0d8c79975cf409994769e9e2c752682f01055eedd52", 1},
		{"fabric.operational.v5", "89fb2c64b483c9005e63a72d69f57658d09db5a3d86fd090d930cddde3446b07", 2},
	} {
		t.Run(tc.version, func(t *testing.T) {
			ctx := testCaller(t, "owner", false)
			root := t.TempDir()
			path := filepath.Join(root, "lab.sqlite")
			if dir := os.Getenv("FABRIC_RELEASE_FIXTURES"); dir != "" {
				if err := environment.BackupDatabase(ctx, filepath.Join(dir, "projection-"+tc.version+".sqlite"), path); err != nil {
					t.Fatal(err)
				}
			} else {
				path = memberArchive(t, root, tc.version)
				updateScanDB(t, path, "UPDATE fabric_batches SET version=4")
			}
			readHash := func() [sha256.Size]byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return sha256.Sum256(b)
			}
			before := readHash()
			ref := environment.CollectionRef{Environment: "lab", Module: "fabric", ID: "old"}
			prior, err := environment.EvaluatedOutcomes(ctx, path, ref, tc.id, nil)
			if err != nil || len(prior) == 0 {
				t.Fatal("missing historical assessment", err)
			}
			q := InsightRequest{Environment: "lab", Collection: "old", Evaluation: tc.id, Rule: "fabric.vpc_member_degraded"}
			p, err := ReadInsight(ctx, path, "risk.evaluate", q)
			if err != nil || p.Evaluation != tc.id || len(p.Findings) != 1 || len(p.Findings[0].EvidenceIDs) != tc.proofs {
				t.Fatalf("frozen evidence unavailable: %+v, %v", p, err)
			}
			q.Subject = p.Findings[0].Subject.ID
			explain, err := ReadInsight(ctx, path, "risk.explain", q)
			if err != nil || explain.Explanation == nil || explain.Explanation.Version != tc.version || len(explain.Explanation.Dimensions) != tc.proofs {
				t.Errorf("wrong historical rule: %+v %v", explain.Explanation, err)
			}
			if before != readHash() {
				t.Fatal("historical query mutated projection")
			}
			plan, err := environment.PreviewConfigurationIndex(ctx, path, "lab")
			if err != nil {
				t.Fatal(err)
			}
			if plan.Version != plan.Target {
				if _, err := environment.ApplyConfigurationIndex(ctx, path, "lab", filepath.Join(root, "before.sqlite"), plan.Digest); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := ScanRisk(ctx, path, "lab", "old", true); err == nil {
				t.Error("implicit migration")
			}
			if queue, err := ScanRisk(ctx, path, "lab", "", false); err != nil || queue.Collection != "" || queue.Deferred != 0 {
				t.Fatalf("migration requeued: %+v %v", queue, err)
			}
			s, err := RebuildRisk(ctx, path, "lab", "old", true)
			if err != nil || s.Evaluation == tc.id || s.Evaluation != evaluationID("old", rules) {
				t.Fatalf("migration: %+v %v", s, err)
			}
			q.Subject = ""
			retired, err := ReadInsight(ctx, path, "risk.evaluate", q)
			if err != nil || retired.Coverage != "missing" || len(retired.Findings) != 0 {
				t.Fatal("retired ID points into active projection", err)
			}
			q.Evaluation = s.Evaluation
			active, err := ReadInsight(ctx, path, "risk.evaluate", q)
			if err != nil || active.Policy != operationalDigest || len(active.Findings) != 1 || len(active.Findings[0].EvidenceIDs) != 2 {
				t.Fatalf("new evaluation: %+v %v", active, err)
			}
			frozen, err := environment.EvaluatedOutcomes(ctx, path, ref, tc.id, nil)
			if err != nil || !reflect.DeepEqual(frozen, prior) {
				t.Fatal("changed frozen outcomes", err)
			}
			if err := environment.Read(ctx, path, func(db *sql.DB) error {
				var v int
				err := db.QueryRowContext(ctx, "SELECT version FROM fabric_batches WHERE collection_id='old'").Scan(&v)
				if err != nil {
					return err
				}
				if v != projectionVersion {
					return fmt.Errorf("projection %d", v)
				}
				if os.Getenv("FABRIC_RELEASE_FIXTURES") != "" {
					var scanned string
					if err := db.QueryRowContext(ctx, "SELECT rules FROM fabric_scans WHERE evaluation_id=?", tc.id).Scan(&scanned); err != nil {
						return err
					}
					if scanned != tc.version {
						return fmt.Errorf("changed frozen receipt %q", scanned)
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReleasedRuleCatalogs(t *testing.T) {
	t.Parallel()
	for _, digest := range []string{digestV4, digestV5, digestV6, operationalDigest} {
		catalog, err := json.Marshal(policyRules(digest))
		if err != nil {
			t.Fatal(err)
		}
		version := 4
		if digest == digestV6 {
			version = 5
		}
		if digest == operationalDigest {
			version = projectionVersion
		}
		got := evidence.DigestString(fmt.Sprintf("%s/%d/%d/%s", policyVersion(digest), version, 15*time.Minute, catalog))
		if string(got) != digest {
			t.Errorf("catalog drift: %s %s", policyVersion(digest), got)
		}
	}
}

func TestSealedLegacyMemberWithoutClockCannotRetire(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	path := memberArchive(t, t.TempDir(), rulesV5)
	updateScanDB(t, path, `UPDATE fabric_batches SET version=4;
 UPDATE private_evaluations SET supporting_at='' WHERE rule='fabric.vpc_member_degraded';
 UPDATE fabric_index_versions SET dirty=0`)
	if _, err := ReadInsight(ctx, path, "risk.evaluate", InsightRequest{Environment: "lab", Collection: "old"}); !errors.Is(err, errEvaluationMismatch) {
		t.Fatalf("clean v5 seal concealed absent clock: %v", err)
	}
	if _, err := RebuildRisk(ctx, path, "lab", "old", true); !errors.Is(err, errEvaluationMismatch) {
		t.Fatalf("retired damaged assessment: %v", err)
	}
	if err := environment.Read(ctx, path, func(db *sql.DB) error {
		var v, headers int
		if err := db.QueryRowContext(ctx, `SELECT version,(SELECT count(*) FROM private_evaluation_headers) FROM fabric_batches WHERE collection_id='old'`).Scan(&v, &headers); err != nil {
			return err
		}
		if v != 4 || headers != 1 {
			t.Errorf("failed migration leaked derived rows: version=%d headers=%d", v, headers)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func memberArchive(t *testing.T, root, version string) string {
	t.Helper()
	at := time.Now().UTC().Add(-time.Minute)
	m := serviceCapture(t, at, "  vn-segment 10100\n", "10100", "Po100")
	m.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		return indexSwitch(ctx, tx, id, &m.Member, rebuildSwitch(ctx, m), m.Proofs, version, false)
	}
	c := environment.Collection{ID: "old", Module: "fabric", Started: at, Finished: at, Devices: []environment.Member{m.Member}}
	if err := environment.Publish(t.Context(), root, "lab", c); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "lab.sqlite")
}

func TestCrossPolicyEvidenceBothDirections(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	path := memberArchive(t, t.TempDir(), rulesV4)
	s, err := ScanRisk(ctx, path, "lab", "old", true)
	if err != nil {
		t.Fatal(err)
	}
	q := InsightRequest{Environment: "lab", Rule: "fabric.vpc_member_degraded", Before: evaluationID("old", rulesV4), After: s.Evaluation}
	for range 2 {
		p, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil || len(p.Findings) != 1 || p.Findings[0].Transition != "incomparable" || len(p.Findings[0].EvidenceIDs) != 2 {
			t.Fatalf("same collection must expose both dependencies: %+v %v", p, err)
		}
		q.Before, q.After = q.After, q.Before
	}
}

func TestWrongConfigurationCommandSameClock(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	path := memberArchive(t, t.TempDir(), rules)
	// Simulate an import that consistently misbound both derived copies.
	updateScanDB(t, path, `UPDATE private_evaluations SET observation_id=(SELECT observation_id FROM fabric_evidence_refs WHERE dimension='vpc')
 WHERE observation_id=(SELECT observation_id FROM fabric_evidence_refs WHERE dimension='configuration');
 UPDATE fabric_evidence_refs SET observation_id=(SELECT observation_id FROM fabric_evidence_refs WHERE dimension='vpc') WHERE dimension='configuration'`)
	if err := environment.VerifyHistory(ctx, path, "lab"); err == nil {
		t.Error("wrong supporting command passed verification")
	}
	q := InsightRequest{Environment: "lab", Collection: "old", Rule: "fabric.vpc_member_degraded"}
	if _, err := ReadInsight(ctx, path, "risk.evaluate", q); !errors.Is(err, errEvaluationMismatch) {
		t.Errorf("wrong supporting command passed read: %v", err)
	}
	if _, err := RebuildRisk(ctx, path, "lab", "old", true); !errors.Is(err, errEvaluationMismatch) {
		t.Errorf("wrong supporting command passed repair: %v", err)
	}
}

func TestUnknownLegacyPolicyCannotBeReinterpreted(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "owner", false)
	path := memberArchive(t, t.TempDir(), "synthetic.unknown")
	updateScanDB(t, path, "UPDATE fabric_batches SET version=4")
	p, err := ReadInsight(ctx, path, "risk.evaluate", InsightRequest{Environment: "lab", Collection: "old"})
	if err != nil || len(p.Findings) != 0 || p.Coverage != "missing" {
		t.Fatalf("accepted unknown policy: %+v %v", p, err)
	}
	if _, err := RebuildRisk(ctx, path, "lab", "old", true); !errors.Is(err, environment.ErrReplayUnavailable) {
		t.Fatalf("retired unknown policy: %v", err)
	}
}
