package app

import (
	"context"
	"database/sql"

	"github.com/gatework/netops/v2/store/environment"
)

// A missing dependency is itself a row with an explicit quality. A deleted
// dependency, swapped dimension or altered clock must invalidate the index,
// even when both sides of a comparison have lost the same evidence.
const scaleChecks = `
 CREATE VIEW IF NOT EXISTS fabric_scale_errors_v4 AS
 SELECT f.collection_id, f.evaluation_id AS record, 0 AS valid
 FROM fabric_evaluations f JOIN fabric_batches b USING(collection_id)
 JOIN fabric_objects o USING(collection_id,subject)
 WHERE b.version IN (3,4) AND f.rule='fabric.switch_scale' AND (
 f.dimension<>'configuration' OR o.kind<>'capacity' OR
 (SELECT count(*) FROM private_evaluation_evidence p
  WHERE p.evaluation_id=f.evaluation_id AND p.device_key=o.device_key AND p.rule=f.rule AND p.subject=f.subject)
 <> CASE o.detail WHEN 'ports' THEN 4 WHEN 'macs' THEN 1 WHEN 'nve_peers' THEN 1
                  WHEN 'vlans' THEN 0 WHEN 'port_channels' THEN 0 ELSE -1 END)
 UNION ALL
 SELECT f.collection_id,f.evaluation_id,0
 FROM private_evaluation_evidence p
 JOIN fabric_evaluations f USING(evaluation_id,subject,rule)
 JOIN fabric_batches b ON b.collection_id=f.collection_id
 JOIN fabric_objects o ON o.collection_id=f.collection_id AND o.subject=f.subject
 LEFT JOIN fabric_evidence_refs r ON r.collection_id=f.collection_id AND r.device_key=o.device_key AND r.dimension=p.dimension
 WHERE b.version IN (3,4) AND (
 f.rule<>'fabric.switch_scale' OR f.collection_id<>p.collection_id OR o.device_key<>p.device_key OR
 NOT (o.detail='ports' AND p.dimension IN ('interfaces','macs','port_channels','cdp')
   OR o.detail='macs' AND p.dimension='macs' OR o.detail='nve_peers' AND p.dimension='nve_peers') OR
 p.quality IS NOT r.quality OR p.observation_id IS NOT r.observation_id OR
 r.observed_at IS NOT (CASE WHEN p.observed_at='' THEN '' ELSE rtrim(rtrim(substr(p.observed_at,1,29),'0'),'.')||'Z' END) OR
 (f.status IN ('pass','fail') AND (r.quality<>'complete' OR r.identity<>'matched')));`

// Older assessments and their scan history remain immutable and addressable
// by ID. Retire only the binding to the active (rebuildable) object index.
const retiredDDL = `
 CREATE TABLE IF NOT EXISTS fabric_retired_versions(
  collection_id TEXT NOT NULL REFERENCES collections ON DELETE CASCADE,
  evaluation_id TEXT PRIMARY KEY, policy TEXT NOT NULL, version INTEGER NOT NULL, outcomes INTEGER NOT NULL
 ) WITHOUT ROWID;
 CREATE INDEX IF NOT EXISTS fabric_retired_collection ON fabric_retired_versions(collection_id);
 CREATE VIEW IF NOT EXISTS fabric_retired_receipts AS
 SELECT v.collection_id,json_array(v.evaluation_id,v.policy,v.version,v.outcomes) AS record,
 h.evaluation_id IS NOT NULL AND v.outcomes=(SELECT count(*) FROM private_evaluations p
  WHERE p.evaluation_id=v.evaluation_id AND p.collection_id=v.collection_id AND p.policy=v.policy) AS valid
 FROM fabric_retired_versions v LEFT JOIN private_evaluation_headers h USING(collection_id,evaluation_id,policy);`

func retireProjection(ctx context.Context, tx *sql.Tx, id string, version int) error {
	if version < 1 {
		return environment.ErrReplayUnavailable
	}
	if version == 4 || version == 5 {
		latest := digestV5
		if version == 5 {
			latest = digestV6
		}
		// Never retire a catalog whose evidence requirements we cannot verify.
		var known bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fabric_batches b
   JOIN fabric_index_versions v USING(collection_id,evaluation_id) WHERE b.collection_id=?1)
   AND NOT EXISTS(SELECT 1 FROM fabric_index_versions WHERE collection_id=?1 AND policy NOT IN (?2,?3,?4))`, id, digestV4, digestV5, latest).Scan(&known); err != nil {
			return err
		}
		if !known {
			return environment.ErrReplayUnavailable
		}
	}
	// Install the evidence tables before querying views against older stores.
	if err := environment.RegisterEvaluation(ctx, tx, id, evaluationID(id, rules), policyDigest(rules)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, evaluationChecks+scaleChecks+retiredDDL); err != nil {
		return err
	}
	if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_retired_versions"); err != nil {
		return err
	}
	if err := environment.RegisterHistoryView(ctx, tx, "fabric_retired_receipts"); err != nil {
		return err
	}
	if version >= 2 {
		if err := checkEvaluationRows(ctx, tx, id); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO fabric_retired_versions
 SELECT h.collection_id,h.evaluation_id,h.policy,b.version,
 (SELECT count(*) FROM private_evaluations p WHERE p.evaluation_id=h.evaluation_id)
 FROM private_evaluation_headers h JOIN fabric_batches b USING(collection_id)
 WHERE h.collection_id=? AND (h.evaluation_id=b.evaluation_id OR h.evaluation_id IN
 (SELECT evaluation_id FROM fabric_index_versions WHERE collection_id=h.collection_id))`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errEvaluationMismatch
	}
	// Objects own only derived facts, edges and the query-side copy of
	// evaluations. Frozen evaluation headers and results have separate FKs.
	for _, stmt := range []string{
		"DELETE FROM fabric_index_versions WHERE collection_id=?",
		"DELETE FROM fabric_evaluations WHERE collection_id=?",
		"DELETE FROM fabric_relations WHERE collection_id=?",
		"DELETE FROM fabric_facts WHERE collection_id=?",
		"DELETE FROM fabric_objects WHERE collection_id=?",
		"DELETE FROM fabric_evidence_refs WHERE collection_id=?",
		"DELETE FROM fabric_batches WHERE collection_id=?",
	} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			return err
		}
	}
	return nil
}
