package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/gatework/fabric/observation"
	"github.com/gatework/netops/v2/store/environment"
)

const riskMaxAge = observation.RiskMaxAge

// Keep frozen outcomes authoritative. Check every row (including missing
// rows in either direction) during history verification. Compare canonical
// UTC strings without reducing nanosecond precision to SQLite milliseconds.
const evaluationChecks = `
 CREATE TABLE IF NOT EXISTS fabric_index_versions(
  collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE, evaluation_id TEXT PRIMARY KEY,
  policy TEXT NOT NULL, dirty INTEGER NOT NULL DEFAULT 0
 ) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS fabric_index_collection ON fabric_index_versions(collection_id);
 CREATE VIEW IF NOT EXISTS fabric_index_errors AS
 SELECT v.collection_id, v.evaluation_id AS record, 0 AS valid
 FROM fabric_index_versions v LEFT JOIN private_evaluation_headers h USING(collection_id,evaluation_id,policy)
 WHERE h.evaluation_id IS NULL
 UNION ALL
 SELECT f.collection_id,f.evaluation_id,0 FROM fabric_evaluations f
 JOIN fabric_batches b ON b.collection_id=f.collection_id AND b.version>=2
 LEFT JOIN fabric_index_versions v ON v.collection_id=f.collection_id AND v.evaluation_id=f.evaluation_id
 LEFT JOIN fabric_objects o USING(collection_id,subject)
 LEFT JOIN private_evaluations p ON p.evaluation_id=f.evaluation_id AND p.collection_id=f.collection_id
   AND p.device_key=o.device_key AND p.subject=f.subject AND p.rule=f.rule
 LEFT JOIN fabric_evidence_refs r ON r.device_key=o.device_key AND r.collection_id=f.collection_id AND r.dimension=f.dimension
 LEFT JOIN fabric_evidence_refs s ON s.device_key=o.device_key AND s.collection_id=f.collection_id AND s.dimension='configuration'
 WHERE v.evaluation_id IS NULL OR p.status IS NOT f.status OR p.severity IS NOT f.severity OR p.policy IS NOT v.policy
 OR r.dimension IS NULL OR p.observation_id IS NOT r.observation_id
 OR r.observed_at IS NOT (CASE WHEN p.observed_at='' THEN '' ELSE rtrim(rtrim(substr(p.observed_at,1,29),'0'),'.')||'Z' END)
 OR (p.supporting_at<>'' AND s.observed_at IS NOT rtrim(rtrim(substr(p.supporting_at,1,29),'0'),'.')||'Z')
 OR (p.status IN ('pass','fail') AND (r.quality<>'complete' OR r.identity<>'matched'
 OR (p.supporting_at<>'' AND (s.quality<>'complete' OR s.identity<>'matched'))))
 UNION ALL
 SELECT p.collection_id,p.evaluation_id,0 FROM private_evaluations p JOIN fabric_index_versions v USING(collection_id,evaluation_id)
 LEFT JOIN fabric_evaluations f USING(collection_id,evaluation_id,subject,rule)
 WHERE f.evaluation_id IS NULL;`

func registerIndexChecks(ctx context.Context, tx *sql.Tx, collection, evaluation, policy string) error {
	if _, err := tx.ExecContext(ctx, evaluationChecks+scaleChecks); err != nil {
		return fmt.Errorf("fabric: install evaluation checks: %w", err)
	}
	if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_index_versions"); err != nil {
		return err
	}
	if err := environment.RegisterHistoryView(ctx, tx, "fabric_index_errors"); err != nil {
		return err
	}
	if err := environment.RegisterHistoryView(ctx, tx, "fabric_scale_errors_v4"); err != nil {
		return err
	}
	if err := installInvalidation(ctx, tx); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO fabric_index_versions(collection_id,evaluation_id,policy) VALUES(?,?,?)`, collection, evaluation, policy)
	return err
}

// No index is published until collection_hash is committed. Subsequent
// changes invalidate the fast path, including row removals by a cascade.
// Only a verified rebuild may clear the marker on a published collection.
func installInvalidation(ctx context.Context, tx *sql.Tx) error {
	// DDL identifiers cannot be parameters. Expand only these fixed table
	// and operation names. Collection identifiers come from the affected row.
	const template = `CREATE TRIGGER IF NOT EXISTS invalidate_{table}_{op} AFTER {op} ON {table}
 WHEN EXISTS(SELECT 1 FROM collection_hash WHERE collection_id IN ({keys}))
 BEGIN UPDATE fabric_index_versions SET dirty=1 WHERE collection_id IN ({keys}) AND dirty=0; END`
	for _, table := range []string{"fabric_evaluations", "private_evaluations", "fabric_evidence_refs", "fabric_objects", "private_evaluation_headers", "private_evaluation_evidence"} {
		for _, op := range []struct{ event, keys string }{
			{"INSERT", "NEW.collection_id"}, {"DELETE", "OLD.collection_id"}, {"UPDATE", "OLD.collection_id,NEW.collection_id"},
		} {
			query := strings.NewReplacer("{table}", table, "{op}", op.event, "{keys}", op.keys).Replace(template)
			if _, err := tx.ExecContext(ctx, query); err != nil {
				return fmt.Errorf("fabric: install evaluation guard: %w", err)
			}
		}
	}
	return nil
}

type evaluationReader interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var errEvaluationMismatch = errors.New("fabric: evaluation index inconsistent with archived evidence")

func verifyEvaluation(ctx context.Context, q evaluationReader, collection, evaluation string) error {
	var dirty bool
	err := q.QueryRowContext(ctx, `SELECT dirty FROM fabric_index_versions v
 JOIN private_evaluation_headers USING(evaluation_id,collection_id,policy)
 WHERE collection_id=? AND evaluation_id=?`, collection, evaluation).Scan(&dirty)
	if errors.Is(err, sql.ErrNoRows) {
		return errEvaluationMismatch
	}
	if err != nil || !dirty {
		return err
	}
	return checkEvaluationRows(ctx, q, collection)
}

func checkEvaluationRows(ctx context.Context, q evaluationReader, collection string) error {
	var invalid bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fabric_index_errors WHERE collection_id=?1 UNION ALL SELECT 1 FROM fabric_scale_errors_v4 WHERE collection_id=?1)`, collection).Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return errEvaluationMismatch
	}
	return nil
}

func sealRebuiltIndex(ctx context.Context, tx *sql.Tx, collection string) error {
	if err := checkEvaluationRows(ctx, tx, collection); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE fabric_index_versions SET dirty=0 WHERE collection_id=?", collection)
	return err
}

func rebuildIndex(ctx context.Context, tx *sql.Tx, id string) error {
	// Rebuilding touches several secondary indexes for every row. Give this
	// dedicated writer a bounded 128 MiB page cache until it closes. This is
	// connection-local and does not change durability or other readers.
	if _, err := tx.ExecContext(ctx, "PRAGMA cache_size=-131072"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, indexDDL); err != nil {
		return err
	}
	var version int
	var indexed string
	err := tx.QueryRowContext(ctx, `SELECT version,evaluation_id FROM fabric_batches WHERE collection_id=?`, id).Scan(&version, &indexed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if version < projectionVersion {
		if err := retireProjection(ctx, tx, id, version); err != nil {
			return err
		}
		return ensureIndex(ctx, tx, id, evaluationID(id, rules))
	}
	if version != projectionVersion || indexed != evaluationID(id, rules) {
		return environment.ErrReplayUnavailable
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM fabric_evaluations WHERE evaluation_id=?", indexed); err != nil {
		return err
	}
	if err := environment.WalkVerified(ctx, tx, "fabric", id, func(m environment.VerifiedMember) error {
		if m.Device.Platform != "nxos" && m.Device.Platform != "cisco_nxos" {
			return environment.ErrReplayUnavailable
		}
		return projectSwitch(ctx, tx, id, &m.Member, rebuildSwitch(ctx, m), m.Proofs, rules, true, true)
	}); err != nil {
		return err
	}
	return sealRebuiltIndex(ctx, tx, id)
}
