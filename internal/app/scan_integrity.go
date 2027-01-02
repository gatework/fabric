package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/evidence"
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

// Existing history views are registered by their exact DDL. Install new
// names rather than changing their meaning in a populated database.
const pageDDL = `
 CREATE TABLE IF NOT EXISTS fabric_risk_pages(
  evaluation_id TEXT PRIMARY KEY REFERENCES fabric_index_versions(evaluation_id) ON DELETE CASCADE,
  collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK(generation>0)
 ) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS fabric_page_collection ON fabric_risk_pages(collection_id);`

// Empty supporting clocks cannot represent confirmed outcomes of rules that
// require configuration. Older v4 member rules deliberately had one proof.
const missingClocks = `SELECT p.collection_id,p.evaluation_id AS record,0 AS valid
 FROM private_evaluations p JOIN fabric_index_versions v USING(collection_id,evaluation_id)
 JOIN fabric_batches b USING(collection_id)
 WHERE b.version IN (4,5) AND p.status IN ('pass','fail') AND (
 p.observed_at='' OR p.observation_id IS NULL OR
 (p.supporting_at='' AND (
 p.rule IN ('fabric.vpc_unhealthy','fabric.vni_not_operational','segment_mapping_conflict')
 OR (p.rule IN ('fabric.vpc_member_unhealthy','fabric.vpc_member_degraded') AND p.policy<>'` + digestV4 + `')))
 OR (p.supporting_at<>'' AND NOT EXISTS(
 SELECT 1 FROM fabric_evidence_refs s JOIN observations o USING(collection_id,device_key,observation_id)
 WHERE s.collection_id=p.collection_id AND s.device_key=p.device_key AND s.dimension='configuration'
 AND o.observed_at=p.supporting_at AND s.quality='complete' AND s.identity='matched')))`

// Even matching private and projected clocks cannot substitute the wrong
// observation from the same session. Compare each complete dimension once,
// against the frozen command digest in the underlying observation.
var sourceMismatch = sourceChecks()

var clockErrors = missingClocks + `
 UNION ALL SELECT r.collection_id,r.device_key,0 FROM fabric_evidence_refs r
 JOIN fabric_batches b USING(collection_id)
 LEFT JOIN observations o USING(collection_id,device_key,observation_id)
 WHERE b.version IN (4,5) AND r.quality='complete' AND ` + sourceMismatch

func sourceChecks() string {
	var q strings.Builder
	q.WriteString(`(
 r.identity<>'matched' OR o.status IS NOT 'complete' OR
 r.observed_at IS NOT rtrim(rtrim(substr(o.observed_at,1,29),'0'),'.')||'Z' OR
 o.command_sha256 IS NOT CASE r.dimension`)
	// Only built-in dimensions and digests are included in persisted view DDL.
	for _, p := range nxos.Probes() {
		fmt.Fprintf(&q, " WHEN '%s' THEN '%s'", p.Dimension, evidence.DigestString(p.Command))
	}
	q.WriteString(" END)")
	return q.String()
}

var projectionChecks = strings.NewReplacer("fabric_scale_errors_v4", "fabric_scale_errors_v5",
	"b.version IN (3,4)", "b.version=5").Replace(scaleChecks) +
	`CREATE VIEW IF NOT EXISTS fabric_clock_errors_v5 AS ` + clockErrors + `;`

// Keep registered v4 and v5 views immutable. Port usage depends on every
// recorded discovery table, with at least one required even for a gap.
var discoveryChecks = strings.NewReplacer(
	"fabric_scale_errors_v4", "fabric_scale_errors_v6",
	"b.version IN (3,4)", "b.version=6",
	"'port_channels','cdp'", "'port_channels','cdp','lldp'",
	"'ports' THEN 4", `'ports' THEN 3 + max(1,(SELECT count(*) FROM fabric_evidence_refs e
 WHERE e.collection_id=f.collection_id AND e.device_key=o.device_key AND e.dimension IN ('cdp','lldp')))`,
).Replace(scaleChecks) + "CREATE VIEW IF NOT EXISTS fabric_projection_clock_errors_v6 AS " +
	strings.ReplaceAll(clockErrors, "b.version IN (4,5)", "b.version=6") + ";"

func registerIndexChecks(ctx context.Context, tx *sql.Tx, collection, evaluation, policy string) error {
	if _, err := tx.ExecContext(ctx, evaluationChecks+scaleChecks+projectionChecks+discoveryChecks+pageDDL); err != nil {
		return fmt.Errorf("fabric: install evaluation checks: %w", err)
	}
	if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_index_versions", "fabric_risk_pages"); err != nil {
		return err
	}
	for _, view := range []string{"fabric_index_errors", "fabric_scale_errors_v4", "fabric_scale_errors_v5", "fabric_clock_errors_v5", "fabric_scale_errors_v6", "fabric_projection_clock_errors_v6"} {
		if err := environment.RegisterHistoryView(ctx, tx, view); err != nil {
			return err
		}
	}
	if err := installInvalidation(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fabric_index_versions(collection_id,evaluation_id,policy) VALUES(?,?,?)`, collection, evaluation, policy); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fabric_risk_pages(evaluation_id,collection_id,generation) VALUES(?,?,1)`, evaluation, collection); err != nil {
		return err
	}
	return installRiskLedger(ctx, tx)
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
	for _, table := range []string{"fabric_evaluations", "private_evaluations", "fabric_evidence_refs", "fabric_objects", "private_evaluation_headers", "private_evaluation_evidence", "observations"} {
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
	var version int
	err := q.QueryRowContext(ctx, `SELECT dirty,version FROM fabric_index_versions v JOIN private_evaluation_headers USING(evaluation_id,collection_id,policy) JOIN fabric_batches b USING(collection_id)
 WHERE v.collection_id=? AND v.evaluation_id=?`, collection, evaluation).Scan(&dirty, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return errEvaluationMismatch
	}
	if err != nil {
		return err
	}
	if dirty {
		return checkEvaluationRows(ctx, q, collection)
	}
	if version == 4 {
		// Pre-v6 writers could seal missing support even on a clean index.
		return checkIndexErrors(ctx, q, collection, "SELECT 1 FROM ("+clockErrors+") WHERE collection_id=?1")
	}
	return nil
}

func checkEvaluationRows(ctx context.Context, q evaluationReader, collection string) error {
	var version int
	if err := q.QueryRowContext(ctx, "SELECT version FROM fabric_batches WHERE collection_id=?", collection).Scan(&version); err != nil {
		return err
	}
	checks := `SELECT 1 FROM fabric_index_errors WHERE collection_id=?1 UNION ALL SELECT 1 FROM fabric_scale_errors_v4 WHERE collection_id=?1`
	switch version {
	case 4:
		checks += ` UNION ALL SELECT 1 FROM (` + clockErrors + `) WHERE collection_id=?1`
	case projectionVersion:
		checks += ` UNION ALL SELECT 1 FROM fabric_scale_errors_v6 WHERE collection_id=?1 UNION ALL SELECT 1 FROM fabric_projection_clock_errors_v6 WHERE collection_id=?1`
	case 5:
		checks += ` UNION ALL SELECT 1 FROM fabric_scale_errors_v5 WHERE collection_id=?1 UNION ALL SELECT 1 FROM fabric_clock_errors_v5 WHERE collection_id=?1`
	}
	return checkIndexErrors(ctx, q, collection, checks)
}

// All checks are literal, version-specific private projection queries.
func checkIndexErrors(ctx context.Context, q evaluationReader, collection, checks string) error {
	var invalid bool
	if err := q.QueryRowContext(ctx, "SELECT EXISTS("+checks+")", collection).Scan(&invalid); err != nil {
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
	if err := sealRebuiltIndex(ctx, tx, id); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE fabric_risk_pages SET generation=generation+1 WHERE evaluation_id=? AND collection_id=?", indexed, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errEvaluationMismatch
	}
	return nil
}
