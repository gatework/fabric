package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"time"

	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
)

// ScanResult identifies a durable evaluation and the preceding scan, if any.
type ScanResult struct {
	Changes           map[string]int `json:"changes"`
	HistoricalChanges map[string]int `json:"historical_changes"`
	StaleEvidence     int            `json:"stale_evidence"`
	Reopened          int            `json:"reopened"`
	Recovered         int            `json:"recovered"`
	Deferred          int            `json:"deferred_batches"`
	NextRetry         string         `json:"next_retry_at,omitempty"`
	Collection        string         `json:"collection_id"`
	Evaluation        string         `json:"evaluation_id"`
	Previous          string         `json:"previous_evaluation_id,omitempty"`
	ScannedAt         string         `json:"scanned_at,omitempty"`
	Failures          int            `json:"failures"`
	Unknown           int            `json:"unknown"`
	Gaps              int            `json:"gaps"`
	Reused            bool           `json:"reused"`
}

// ScanRisk is local administrative work. The scheduler drains the oldest
// unscanned batch first. Neither entry point falls back to live observations.
func ScanRisk(ctx context.Context, path, name, id string, verify bool) (ScanResult, error) {
	return scanRisk(ctx, path, name, id, verify, false)
}

// RebuildRisk replays an explicitly selected acquisition. Rebuildable rows
// are regenerated from verified observations. Frozen outcomes never change.
func RebuildRisk(ctx context.Context, path, name, id string, verify bool) (ScanResult, error) {
	if id == "" {
		return ScanResult{}, environment.ErrReplayUnavailable
	}
	return scanRisk(ctx, path, name, id, verify, true)
}

func scanRisk(ctx context.Context, path, name, id string, verify, rebuild bool) (result ScanResult, err error) {
	stats := scanTimings{start: time.Now()}
	defer func() { stats.log(ctx, result, err) }()
	if _, err = os.Stat(path); err != nil {
		return result, err
	}
	at := time.Now()
	lock, err := disk.Lock(ctx, path+".risk.lock", time.Second)
	stats.lock = time.Since(at)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if verify && !rebuild {
		if err = environment.VerifyHistory(ctx, path, name); err != nil {
			return result, err
		}
	}
	at = time.Now()
	db, err := environment.OpenWriter(ctx, path, name)
	stats.writer = time.Since(at)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	result, err = stats.drain(ctx, db, id, rebuild)
	if err == nil && verify && rebuild {
		err = environment.VerifyHistory(ctx, path, name)
	}
	return result, err
}

func (stats *scanTimings) drain(ctx context.Context, db *environment.DB, id string, rebuild bool) (result ScanResult, err error) {
	for range 100 {
		result = ScanResult{Changes: map[string]int{}, HistoricalChanges: map[string]int{}}
		waitStart := time.Now()
		err = db.Write(ctx, func(tx *sql.Tx) error {
			stats.writer += time.Since(waitStart)
			ruleStart := time.Now()
			defer func() { stats.rules += time.Since(ruleStart) }()
			if err := installScan(ctx, tx); err != nil {
				return err
			}
			if rebuild {
				if err := rebuildIndex(ctx, tx, id); err != nil {
					return err
				}
			}
			return runScan(ctx, tx, id, &result)
		})

		if err != nil {
			// A rolled-back scan has no publishable outcome. Keep only
			// the batch identity for diagnosis and automatic backoff.
			result = ScanResult{Collection: result.Collection}
		}
		if err == nil || id != "" || result.Collection == "" || ctx.Err() != nil {
			return result, err
		}
		// The failed transaction has already rolled back. Persist the gap
		// separately so an unavailable batch cannot starve newer evidence.
		if deferErr := deferScan(ctx, db, result.Collection, err); deferErr != nil {
			return result, errors.Join(err, deferErr)
		}
	}
	return result, err
}

func runScan(ctx context.Context, tx *sql.Tx, id string, out *ScanResult) error {
	if id == "" {
		if _, err := tx.ExecContext(ctx, indexDDL); err != nil {
			return err
		}
		var skipped int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM fabric_batches WHERE version<>?", projectionVersion).Scan(&skipped); err != nil {
			return err
		}
		if skipped > 0 {
			riskLogger(ctx).WarnContext(ctx, "fabric risk scan skipped incompatible projections", "reason", "migration_required", "batches", skipped)
		}
		err := tx.QueryRowContext(ctx, `SELECT c.collection_id FROM collections c WHERE module='fabric'
 AND NOT EXISTS(SELECT 1 FROM fabric_batches b WHERE b.collection_id=c.collection_id AND b.version<>?3)
 AND NOT EXISTS(SELECT 1 FROM fabric_scans s WHERE s.collection_id=c.collection_id AND s.rules=?1)
 AND NOT EXISTS(SELECT 1 FROM fabric_scan_failures q WHERE q.collection_id=c.collection_id AND q.rules=?1 AND q.next_try>?2)
 ORDER BY coalesce(nullif(finished_at,''),started_at),c.collection_id LIMIT 1`, rules, time.Now().UTC().Unix(), projectionVersion).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			out.Reused = true
			return scanGaps(ctx, tx, out)
		}
		if err != nil {
			return err
		}
	}
	out.Collection = id
	out.Evaluation = evaluationID(id, rules)
	var current, history []byte
	err := tx.QueryRowContext(ctx, `SELECT s.scanned_at,s.previous,s.failures,s.unknowns,s.gaps,s.changes,d.history,d.stale,d.reopened,d.recovered
	FROM fabric_scans s JOIN fabric_scan_details d USING(collection_id,evaluation_id)
	WHERE s.evaluation_id=? AND s.rules=?`, out.Evaluation, rules).Scan(&out.ScannedAt, &out.Previous, &out.Failures, &out.Unknown, &out.Gaps, &current, &history, &out.StaleEvidence, &out.Reopened, &out.Recovered)
	switch {
	case err == nil:
		if err := verifyEvaluation(ctx, tx, id, out.Evaluation); err != nil {
			return err
		}
		out.Reused = true
		if err := json.Unmarshal(history, &out.HistoricalChanges); err != nil {
			return err
		}
		if err := json.Unmarshal(current, &out.Changes); err != nil {
			return err
		}
	case errors.Is(err, sql.ErrNoRows):
		if err := ensureIndex(ctx, tx, id, out.Evaluation); err != nil {
			return err
		}
		if err := archiveScan(ctx, tx, out); err != nil {
			return err
		}
	default:
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM fabric_scan_failures WHERE collection_id=? AND rules=?", id, rules); err != nil {
		return err
	}
	return scanGaps(ctx, tx, out)
}

func ensureIndex(ctx context.Context, tx *sql.Tx, id, evaluation string) error {
	if _, err := tx.ExecContext(ctx, indexDDL); err != nil {
		return err
	}
	var indexed string
	var version int
	err := tx.QueryRowContext(ctx, "SELECT evaluation_id,version FROM fabric_batches WHERE collection_id=?", id).Scan(&indexed, &version)
	existing := err == nil
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	case existing && version != projectionVersion:
		return fmt.Errorf("fabric: incompatible projection version")
	case existing && indexed == evaluation:
		return verifyEvaluation(ctx, tx, id, evaluation)
	}
	// A rules-only upgrade reuses the original facts and creates an
	// independent evaluation. Never modify a previous verdict or evidence.
	if existing {
		if err := environment.RegisterEvaluation(ctx, tx, id, evaluation, policyDigest(rules)); err != nil {
			return err
		}
		if err := registerIndexChecks(ctx, tx, id, evaluation, policyDigest(rules)); err != nil {
			return err
		}
	}
	if err := environment.WalkVerified(ctx, tx, "fabric", id, func(m environment.VerifiedMember) error {
		if m.Device.Platform != "nxos" && m.Device.Platform != "cisco_nxos" {
			return environment.ErrReplayUnavailable
		}
		return indexSwitch(ctx, tx, id, &m.Member, rebuildSwitch(ctx, m), m.Proofs, rules, existing)
	}); err != nil {
		return err
	}
	if existing {
		if _, err = tx.ExecContext(ctx, "UPDATE fabric_batches SET evaluation_id=? WHERE collection_id=?", evaluation, id); err != nil {
			return err
		}
	}
	return sealRebuiltIndex(ctx, tx, id)
}

func archiveScan(ctx context.Context, tx *sql.Tx, out *ScanResult) error {
	err := tx.QueryRowContext(ctx, `SELECT
   (SELECT count(*) FROM private_evaluations WHERE evaluation_id=?1 AND status='fail'),
   (SELECT count(*) FROM private_evaluations WHERE evaluation_id=?1 AND status='unknown'),
   (SELECT count(*) FROM fabric_evidence_refs WHERE collection_id=?2 AND quality IN ('partial','missing')),
   coalesce((SELECT s.evaluation_id FROM fabric_scans s JOIN collections a USING(collection_id) JOIN collections b ON b.collection_id=?2
    WHERE s.rules=?3 AND (coalesce(nullif(a.finished_at,''),a.started_at),a.collection_id)<(coalesce(nullif(b.finished_at,''),b.started_at),b.collection_id)
    ORDER BY coalesce(nullif(a.finished_at,''),a.started_at) DESC,a.collection_id DESC LIMIT 1),'')`, out.Evaluation, out.Collection, rules).Scan(&out.Failures, &out.Unknown, &out.Gaps, &out.Previous)
	if err != nil {
		return err
	}
	if out.Previous != "" {
		var old string
		if err := tx.QueryRowContext(ctx, "SELECT collection_id FROM fabric_scans WHERE evaluation_id=?", out.Previous).Scan(&old); err != nil {
			return err
		}
		if err := verifyEvaluation(ctx, tx, old, out.Previous); err != nil {
			return err
		}
	}
	out.HistoricalChanges, err = environment.TransitionCounts(ctx, tx, out.Previous, out.Evaluation)
	if err != nil {
		return err
	}
	out.Changes = maps.Clone(out.HistoricalChanges)
	now := time.Now().UTC()
	if err := installRiskLedger(ctx, tx); err != nil {
		return err
	}
	if err := installLedgerChecks(ctx, tx); err != nil {
		return err
	}
	// Verify the bounded active ledger before releasing any of its sources.
	var broken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fabric_clock_errors_v6 WHERE valid IS NOT 1 OR collection_id IS NULL)
 OR EXISTS(SELECT 1 FROM fabric_clock_set_errors)`).Scan(&broken); err != nil {
		return err
	}
	if broken {
		return errEvaluationMismatch
	}
	if err := advanceRisks(ctx, tx, out, now); err != nil {
		return err
	}
	history, err := json.Marshal(out.HistoricalChanges)
	if err != nil {
		return err
	}
	data, err := json.Marshal(out.Changes)
	if err != nil {
		return err
	}
	out.ScannedAt = now.Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx, `INSERT INTO fabric_scans VALUES(?,?,?,?,?,?,?,?,?)`, out.Evaluation, out.Collection, out.Previous, out.Failures, out.Unknown, out.Gaps, out.ScannedAt, string(data), rules)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO fabric_scan_details VALUES(?,?,?,?,?,?,?)`, out.Evaluation, out.Collection, string(history), out.StaleEvidence, out.Reopened, out.Recovered, int(riskMaxAge.Seconds()))
	return err
}
