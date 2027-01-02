package app

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

const riskLedgerDDL = `
CREATE INDEX IF NOT EXISTS fabric_dirty_policy ON fabric_index_versions(policy,collection_id) WHERE dirty<>0;
CREATE INDEX IF NOT EXISTS fabric_failure_lookup ON private_evaluations(policy,device_key,rule,subject,collection_id) WHERE status='fail';
CREATE TABLE IF NOT EXISTS fabric_failure_clocks(
 policy TEXT NOT NULL, device_key TEXT NOT NULL, rule TEXT NOT NULL, subject TEXT NOT NULL,
 dimension TEXT NOT NULL, observed_at TEXT NOT NULL, observation_id TEXT NOT NULL,
 collection_id TEXT NOT NULL REFERENCES collections ON DELETE RESTRICT, evaluation_id TEXT NOT NULL, owner TEXT NOT NULL UNIQUE,
 PRIMARY KEY(policy,device_key,rule,subject,dimension)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fabric_clock_collection ON fabric_failure_clocks(collection_id);
-- Scan receipts may rotate before the failure they pinned. These counters
-- belong to the open episode, never to the retained batch's scan receipt.
CREATE TABLE IF NOT EXISTS fabric_open_risks(
 policy TEXT NOT NULL, device_key TEXT NOT NULL, rule TEXT NOT NULL, subject TEXT NOT NULL,
 first_seen TEXT NOT NULL,last_confirmed TEXT NOT NULL,consecutive INTEGER NOT NULL,recurrences INTEGER NOT NULL,
 PRIMARY KEY(policy,device_key,rule,subject)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fabric_closed_risks(
 policy TEXT NOT NULL, device_key TEXT NOT NULL, rule TEXT NOT NULL, subject TEXT NOT NULL,
 batch_at TEXT NOT NULL, collection_id TEXT NOT NULL,
 PRIMARY KEY(policy,device_key,rule,subject,batch_at,collection_id)
) WITHOUT ROWID;

-- Keep the first retirement of each kind in an episode. An unscanned
-- failure is a gap. A scanned one can be superseded by retained clocks,
-- but only within their actual historical range.
CREATE TABLE IF NOT EXISTS fabric_unverified_cuts(
 policy TEXT NOT NULL, device_key TEXT NOT NULL, rule TEXT NOT NULL, subject TEXT NOT NULL,
 batch_at TEXT NOT NULL, collection_id TEXT NOT NULL,
 since_id TEXT NOT NULL, scanned INTEGER NOT NULL,
 PRIMARY KEY(policy,device_key,rule,subject,since_id,scanned)
) WITHOUT ROWID;
-- The earliest gap answers historical comparisons. The last retired
-- failure independently prevents an older scan from closing a live episode.
CREATE TABLE IF NOT EXISTS fabric_latest_retirements(
 policy TEXT NOT NULL,device_key TEXT NOT NULL,rule TEXT NOT NULL,subject TEXT NOT NULL,
 batch_at TEXT NOT NULL,collection_id TEXT NOT NULL,
 PRIMARY KEY(policy,device_key,rule,subject)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS fabric_retire_latest BEFORE DELETE ON private_evaluations
 WHEN OLD.status='fail'
 BEGIN INSERT INTO fabric_latest_retirements
 SELECT OLD.policy,OLD.device_key,OLD.rule,OLD.subject,coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id
 FROM fabric_batches b JOIN collections c USING(collection_id)
 WHERE b.version=5 AND b.collection_id=OLD.collection_id AND b.evaluation_id=OLD.evaluation_id
 ON CONFLICT(policy,device_key,rule,subject) DO UPDATE SET batch_at=excluded.batch_at,collection_id=excluded.collection_id
 WHERE (excluded.batch_at,excluded.collection_id)>(batch_at,collection_id);
 END;
CREATE TRIGGER IF NOT EXISTS fabric_retire_failure_v6 BEFORE DELETE ON private_evaluations
 WHEN OLD.status='fail'
 BEGIN INSERT INTO fabric_unverified_cuts
 SELECT OLD.policy,OLD.device_key,OLD.rule,OLD.subject,coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id,
 coalesce((SELECT r.collection_id FROM fabric_closed_risks r
 WHERE r.policy=OLD.policy AND r.device_key=OLD.device_key AND r.rule=OLD.rule AND r.subject=OLD.subject
 AND (r.batch_at,r.collection_id)<(coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)
 ORDER BY r.batch_at DESC,r.collection_id DESC LIMIT 1),''),
 EXISTS(SELECT 1 FROM fabric_scans WHERE evaluation_id=OLD.evaluation_id)
 FROM fabric_batches b JOIN collections c USING(collection_id)
 WHERE b.version=5 AND b.collection_id=OLD.collection_id AND b.evaluation_id=OLD.evaluation_id
 ON CONFLICT(policy,device_key,rule,subject,since_id,scanned) DO UPDATE SET batch_at=excluded.batch_at,collection_id=excluded.collection_id
 WHERE (excluded.batch_at,excluded.collection_id)<(batch_at,collection_id);
 END;`

var discoveryRetirement = strings.NewReplacer(
	"fabric_retire_latest ", "fabric_retire_latest_v7 ",
	"fabric_retire_failure_v6 ", "fabric_retire_failure_v7 ",
	"b.version=5", "b.version=6",
).Replace(riskLedgerDDL[strings.Index(riskLedgerDDL, "CREATE TRIGGER"):])

func installRiskLedger(ctx context.Context, tx *sql.Tx) error {
	if err := installScan(ctx, tx); err != nil {
		return err
	}
	var hasLatest bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_latest_retirements')").Scan(&hasLatest); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, riskLedgerDDL+discoveryRetirement); err != nil {
		return err
	}
	if !hasLatest {
		// The previous candidate only tracked earliest gaps. Bound the
		// unknown tail by the latest published batch at installation.
		if _, err := tx.ExecContext(ctx, `INSERT INTO fabric_latest_retirements
 SELECT DISTINCT u.policy,u.device_key,u.rule,u.subject,c.batch_at,c.collection_id
 FROM fabric_unverified_cuts u CROSS JOIN (
 SELECT coalesce(nullif(finished_at,''),started_at) batch_at,collection_id FROM collections
 WHERE module='fabric' ORDER BY batch_at DESC,collection_id DESC LIMIT 1) c`); err != nil {
			return err
		}
	}
	return environment.RegisterPrivateIndexes(ctx, tx, "fabric_failure_clocks", "fabric_open_risks", "fabric_closed_risks", "fabric_unverified_cuts", "fabric_latest_retirements")
}

// Only the active per-dimension sources are pinned. A change of owner or
// source is published in the same transaction as the scan receipt.
const ledgerChecks = `
CREATE VIEW IF NOT EXISTS fabric_clock_errors_v6 AS
 SELECT c.collection_id,c.owner AS record,0 AS valid FROM fabric_failure_clocks c
 LEFT JOIN private_collection_holds h ON h.collection_id=c.collection_id AND h.kind='fabric_risk' AND h.owner=c.owner
 LEFT JOIN private_evaluations p ON p.collection_id=c.collection_id AND p.evaluation_id=c.evaluation_id AND p.device_key=c.device_key AND p.rule=c.rule AND p.subject=c.subject AND p.policy=c.policy
 LEFT JOIN observations o ON o.collection_id=c.collection_id AND o.device_key=c.device_key AND o.observation_id=c.observation_id
 WHERE h.owner IS NULL OR NOT EXISTS (SELECT 1 FROM fabric_open_risks a WHERE a.policy=c.policy AND a.device_key=c.device_key AND a.rule=c.rule AND a.subject=c.subject)
 OR p.status IS NOT 'fail' OR o.observed_at IS NOT c.observed_at OR
 CASE c.dimension
 WHEN 'primary' THEN p.observation_id IS NOT c.observation_id OR p.observed_at IS NOT c.observed_at
 WHEN 'configuration' THEN p.supporting_at IS NOT c.observed_at OR NOT EXISTS(
  SELECT 1 FROM fabric_evidence_refs r WHERE r.collection_id=c.collection_id AND r.device_key=c.device_key AND r.dimension='configuration' AND r.observation_id=c.observation_id)
 ELSE NOT EXISTS(SELECT 1 FROM private_evaluation_evidence e WHERE e.evaluation_id=c.evaluation_id AND e.device_key=c.device_key AND e.rule=c.rule AND e.subject=c.subject
 AND e.dimension=c.dimension AND e.observation_id=c.observation_id AND e.observed_at=c.observed_at AND e.quality='complete') END
 UNION ALL SELECT h.collection_id,h.owner,0 FROM private_collection_holds h LEFT JOIN fabric_failure_clocks c
 ON c.owner=h.owner AND c.collection_id=h.collection_id WHERE h.kind='fabric_risk' AND c.owner IS NULL
 UNION ALL SELECT c.collection_id,json_array('episode',c.owner,a.first_seen,a.last_confirmed,a.consecutive,a.recurrences),
 a.first_seen<>'' AND a.last_confirmed<>'' AND a.consecutive>0 AND a.recurrences>=0
 FROM fabric_open_risks a LEFT JOIN fabric_failure_clocks c USING(policy,device_key,rule,subject)
 WHERE c.dimension='primary' OR c.dimension IS NULL;
CREATE TRIGGER IF NOT EXISTS fabric_require_clock_hold BEFORE DELETE ON private_collection_holds
 WHEN OLD.kind='fabric_risk' AND EXISTS(SELECT 1 FROM fabric_failure_clocks c WHERE c.owner=OLD.owner AND c.collection_id=OLD.collection_id)
 BEGIN SELECT RAISE(ABORT,'fabric: active risk evidence'); END;`

// Start from open episodes. Iterating only the surviving clocks would
// miss a dimension if both its clock and its hold were lost together.
// Keep the previously registered history view's DDL byte-for-byte stable.
const clockSetChecks = `
CREATE VIEW IF NOT EXISTS fabric_clock_set_errors AS
 SELECT c.collection_id, json_array(a.policy,a.device_key,a.rule,a.subject) AS record,0 AS valid
 FROM fabric_open_risks a
 LEFT JOIN fabric_failure_clocks c ON c.policy=a.policy AND c.device_key=a.device_key
 AND c.rule=a.rule AND c.subject=a.subject AND c.dimension='primary'
 LEFT JOIN private_evaluations p ON p.evaluation_id=c.evaluation_id AND p.device_key=c.device_key
 AND p.rule=c.rule AND p.subject=c.subject AND p.policy=c.policy
 WHERE p.evaluation_id IS NULL OR
 (p.supporting_at<>'') <> EXISTS(SELECT 1 FROM fabric_failure_clocks w WHERE w.policy=a.policy
 AND w.device_key=a.device_key AND w.rule=a.rule AND w.subject=a.subject AND w.dimension='configuration')
 OR EXISTS(SELECT 1 FROM private_evaluation_evidence e
 WHERE e.evaluation_id=p.evaluation_id AND e.device_key=p.device_key AND e.rule=p.rule AND e.subject=p.subject
 AND NOT EXISTS(SELECT 1 FROM fabric_failure_clocks w WHERE w.policy=a.policy AND w.device_key=a.device_key
 AND w.rule=a.rule AND w.subject=a.subject AND w.dimension=e.dimension));`

func installLedgerChecks(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, ledgerChecks+clockSetChecks); err != nil {
		return err
	}
	if err := environment.RegisterHistoryView(ctx, tx, "fabric_clock_errors_v6"); err != nil {
		return err
	}
	return environment.RegisterHistoryView(ctx, tx, "fabric_clock_set_errors")
}

func (k riskKey) hold(c failureClock) environment.Hold {
	owner := evidence.NewHasher("fabric/risk-clock/v6").String("policy", operationalDigest).String("device", k.Device).String("rule", k.Rule).String("subject", k.Subject).String("dimension", c.dimension).Sum()
	return environment.Hold{CollectionID: c.source, Kind: "fabric_risk", Owner: string(owner)}
}

type savedWindow struct {
	failureWindow
	newer, absent            bool
	firstSeen, lastConfirmed string
	consecutive, recurrences int
}

func savedWindows(ctx context.Context, tx *sql.Tx, id string) (map[riskKey]savedWindow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT w.device_key,w.rule,w.subject,w.dimension,w.collection_id,w.evaluation_id,w.observation_id,w.observed_at,w.owner,a.first_seen,a.last_confirmed,a.consecutive,a.recurrences,
 p.evaluation_id IS NULL AND NOT EXISTS(
 SELECT 1 FROM fabric_closed_risks b WHERE b.policy=w.policy AND b.device_key=w.device_key AND b.rule=w.rule AND b.subject=w.subject
 AND (b.batch_at,b.collection_id)>=(coalesce(nullif(n.finished_at,''),n.started_at),n.collection_id)),
 (coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)>(coalesce(nullif(n.finished_at,''),n.started_at),n.collection_id)
 OR EXISTS (SELECT 1 FROM fabric_latest_retirements u
 WHERE u.policy=w.policy AND u.device_key=w.device_key AND u.rule=w.rule AND u.subject=w.subject
 AND (u.batch_at,u.collection_id)>(coalesce(nullif(n.finished_at,''),n.started_at),n.collection_id))
 OR EXISTS (SELECT 1 FROM members m JOIN collections later USING(collection_id) JOIN fabric_batches fb USING(collection_id)
 LEFT JOIN fabric_index_versions v ON v.collection_id=fb.collection_id AND v.evaluation_id=fb.evaluation_id AND v.policy=w.policy
 WHERE m.device_key=w.device_key AND fb.version IN (5,6) AND coalesce(v.dirty,1)<>0
 AND (coalesce(nullif(later.finished_at,''),later.started_at),later.collection_id)>(coalesce(nullif(n.finished_at,''),n.started_at),n.collection_id))
 OR EXISTS (SELECT 1 FROM private_evaluations x JOIN collections newer USING(collection_id)
 WHERE x.policy=w.policy AND x.device_key=w.device_key AND x.rule=w.rule AND x.subject=w.subject AND x.status='fail'
 AND (coalesce(nullif(newer.finished_at,''),newer.started_at),newer.collection_id)>(coalesce(nullif(n.finished_at,''),n.started_at),n.collection_id))
 FROM fabric_failure_clocks w LEFT JOIN fabric_open_risks a USING(policy,device_key,rule,subject) JOIN collections c USING(collection_id) JOIN collections n ON n.collection_id=?1
 JOIN members selected ON selected.collection_id=n.collection_id AND selected.device_key=w.device_key
 LEFT JOIN private_evaluations p ON p.evaluation_id=?2 AND p.device_key=w.device_key AND p.rule=w.rule AND p.subject=w.subject AND p.policy=w.policy
 WHERE w.policy=?3`, id, evaluationID(id, rules), operationalDigest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[riskKey]savedWindow{}
	for rows.Next() {
		var k riskKey
		var c failureClock
		var at, owner string
		var counters savedWindow
		if err := rows.Scan(&k.Device, &k.Rule, &k.Subject, &c.dimension, &c.source, &c.evaluation, &c.observation, &at, &owner, &counters.firstSeen, &counters.lastConfirmed, &counters.consecutive, &counters.recurrences, &counters.absent, &counters.newer); err != nil {
			return nil, err
		}
		c.at, err = time.Parse(time.RFC3339Nano, at)
		if err != nil || owner != k.hold(c).Owner {
			return nil, errEvaluationMismatch
		}
		prior := result[k]
		counters.failureWindow = prior.failureWindow
		counters.include(c)
		counters.newer = prior.newer || counters.newer
		result[k] = counters
	}
	return result, rows.Err()
}

func (k riskKey) replaceClocks(ctx context.Context, tx *sql.Tx, old, next failureWindow) error {
	var acquire, release []environment.Hold
	for dim, c := range old.latest {
		if c.source != next.latest[dim].source {
			release = append(release, k.hold(c))
		}
	}
	for dim, c := range next.latest {
		if c.source != old.latest[dim].source {
			acquire = append(acquire, k.hold(c))
		}
	}
	if len(acquire)+len(release) == 0 {
		return nil
	}
	if err := environment.ExchangeHoldsIn(ctx, tx, acquire, nil); err != nil {
		return err
	}
	for _, h := range release {
		if _, err := tx.ExecContext(ctx, "DELETE FROM fabric_failure_clocks WHERE owner=?", h.Owner); err != nil {
			return err
		}
	}
	for dim, c := range next.latest {
		if c.source == old.latest[dim].source {
			continue
		}
		at := c.at.UTC().Format("2006-01-02T15:04:05.000000000Z")
		if _, err := tx.ExecContext(ctx, `INSERT INTO fabric_failure_clocks VALUES(?,?,?,?,?,?,?,?,?,?)`, operationalDigest, k.Device, k.Rule, k.Subject, dim, at, c.observation, c.source, c.evaluation, k.hold(c).Owner); err != nil {
			return err
		}
	}
	return environment.ExchangeHoldsIn(ctx, tx, nil, release)
}
