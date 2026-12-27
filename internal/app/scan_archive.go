package app

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

const scanDDL = `
CREATE TABLE IF NOT EXISTS fabric_scans(
 evaluation_id TEXT PRIMARY KEY,collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE,
 previous TEXT NOT NULL, failures INTEGER NOT NULL, unknowns INTEGER NOT NULL,gaps INTEGER NOT NULL,
 scanned_at TEXT NOT NULL, changes TEXT NOT NULL, rules TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fabric_scan_collection ON fabric_scans(collection_id,rules);
CREATE TABLE IF NOT EXISTS fabric_scan_details(
 evaluation_id TEXT PRIMARY KEY REFERENCES fabric_scans ON DELETE CASCADE,
 collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE,
 history TEXT NOT NULL, stale INTEGER NOT NULL, reopened INTEGER NOT NULL, recovered INTEGER NOT NULL, max_age_seconds INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fabric_scan_failures(
 collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE, rules TEXT NOT NULL,
 code TEXT NOT NULL, attempts INTEGER NOT NULL, attempted INTEGER NOT NULL, next_try INTEGER NOT NULL,
 PRIMARY KEY(collection_id,rules)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fabric_risk_history(
 collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE, evaluation_id TEXT NOT NULL,
 policy TEXT NOT NULL, device_key TEXT NOT NULL, rule TEXT NOT NULL, subject TEXT NOT NULL,
 first_seen TEXT NOT NULL, last_confirmed TEXT NOT NULL, consecutive INTEGER NOT NULL, recurrences INTEGER NOT NULL,
 recovered_at TEXT NOT NULL, proof TEXT NOT NULL, supporting_proof TEXT NOT NULL, observed_at TEXT NOT NULL,
 supporting_at TEXT NOT NULL, batch_at TEXT NOT NULL,
 PRIMARY KEY(evaluation_id,device_key,rule,subject)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fabric_risk_timeline ON fabric_risk_history(policy,device_key,rule,subject,batch_at DESC,collection_id DESC);
CREATE INDEX IF NOT EXISTS fabric_risk_collection ON fabric_risk_history(collection_id);
CREATE VIEW IF NOT EXISTS fabric_scan_receipts AS
 SELECT collection_id,json_array('scan',evaluation_id,previous,failures,unknowns,gaps,scanned_at,changes,rules) AS record,
 json_valid(changes) AS valid FROM fabric_scans
 UNION ALL SELECT collection_id,json_array('detail',evaluation_id,history,stale,reopened,recovered,max_age_seconds),json_valid(history) FROM fabric_scan_details
 UNION ALL SELECT collection_id,json_array('failure',rules,code,attempts,attempted,next_try),next_try>attempted FROM fabric_scan_failures
 UNION ALL SELECT collection_id,json_array('lifecycle',evaluation_id,policy,device_key,rule,subject,first_seen,last_confirmed,
 consecutive,recurrences,recovered_at,proof,supporting_proof,observed_at,supporting_at,batch_at),proof<>'' FROM fabric_risk_history;`

func installScan(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, scanDDL); err != nil {
		return err
	}
	if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_scans", "fabric_scan_details", "fabric_scan_failures", "fabric_risk_history"); err != nil {
		return err
	}
	return environment.RegisterHistoryView(ctx, tx, "fabric_scan_receipts")
}

func deferScan(ctx context.Context, db *environment.DB, id string, cause error) error {
	code := failure.Primary(cause).String()
	switch {
	case errors.Is(cause, environment.ErrReplayUnavailable):
		code = "replay_unavailable"
	case errors.Is(cause, errEvaluationMismatch):
		code = "evaluation_mismatch"
	}
	return db.Write(ctx, func(tx *sql.Tx) error {
		if err := installScan(ctx, tx); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO fabric_scan_failures VALUES(?1,?2,?3,1,?4,?4+900)
 ON CONFLICT(collection_id,rules) DO UPDATE SET code=excluded.code,attempts=attempts+1,
 attempted=excluded.attempted,next_try=excluded.attempted+min(86400,900<<min(attempts,7))`, id, rules, code, time.Now().UTC().Unix())
		return err
	})
}

func scanGaps(ctx context.Context, tx *sql.Tx, out *ScanResult) error {
	var next int64
	err := tx.QueryRowContext(ctx, "SELECT count(*),coalesce(min(next_try),0) FROM fabric_scan_failures WHERE rules=?", rules).Scan(&out.Deferred, &next)
	if next != 0 {
		out.NextRetry = time.Unix(next, 0).UTC().Format(time.RFC3339)
	}
	return err
}
