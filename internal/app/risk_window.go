package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/store/environment"
)

// The policy is fixed for a read. The subject alone does not identify a
// judgment: a single object can be the subject of several independent rules.
type riskKey struct{ Device, Rule, Subject string }

func keyOf(o *assess.Observation) riskKey { return riskKey{o.DeviceKey, o.Rule, o.Subject} }

type failureClock struct {
	dimension, source, evaluation, observation string
	at                                         time.Time
}
type failureWindow struct {
	latest     map[string]failureClock
	anchor     *assess.Observation
	incomplete bool
	lost       bool
}

func (w *failureWindow) include(c failureClock) {
	if c.at.IsZero() || c.dimension == "" || c.observation == "" {
		w.incomplete = true
		return
	}
	if w.latest == nil {
		w.latest = make(map[string]failureClock)
	}
	old := w.latest[c.dimension]
	if c.at.After(old.at) || (c.at.Equal(old.at) && c.source < old.source) {
		w.latest[c.dimension] = c
	}
}

// The primary command and optional configuration clock occupy fixed slots.
// Scale rules additionally require an exact set of named observations.
func (w *failureWindow) add(o assess.Observation, source, evaluation, support string) {
	w.include(failureClock{"primary", source, evaluation, o.ObservationID, o.ObservedAt})
	if !o.SupportingAt.IsZero() {
		w.include(failureClock{"configuration", source, evaluation, support, o.SupportingAt})
	}
	for _, p := range o.Evidence {
		if p.Quality != "complete" {
			w.incomplete = true
			continue
		}
		w.include(failureClock{p.Dimension, source, evaluation, p.ObservationID, p.ObservedAt})
	}
}

// A set of maxima only vetoes recovery. A positive result still requires
// one complete, fresh pass and its own original command receipts.
func (w *failureWindow) veto(pass *assess.Observation) string {
	if w.lost || w.incomplete || len(w.latest) == 0 {
		return "missing_failure_history"
	}
	if !pass.ObservedAt.After(w.latest["primary"].at) {
		return "not_newer"
	}
	n := 1 + len(pass.Evidence)
	if !pass.SupportingAt.IsZero() {
		n++
		c, ok := w.latest["configuration"]
		if !ok || !pass.SupportingAt.After(c.at) {
			return "support_not_newer"
		}
	}
	if len(w.latest) != n {
		return "missing_failure_history"
	}
	for _, p := range pass.Evidence {
		if c, ok := w.latest[p.Dimension]; !ok || !p.ObservedAt.After(c.at) {
			return "evidence_not_advanced"
		}
	}
	return ""
}

type riskReader interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Read one page of keys in a single indexed query. Include unscanned
// judgments, but never a failure after the requested batch. Missing or dirty
// provenance cannot authorize recovery. An unknown outcome adds no clock.
// For a fixed comparison, keep the chosen failure in the interval even
// when a later scan closed the episode before the chosen pass.
// SQLite's unary + excludes the low-selectivity quality index here.
// Seek by (collection_id, device_key) even on a fully healthy fleet.
var failuresBefore = `
SELECT p.device_key,p.rule,p.subject,p.collection_id,p.evaluation_id,p.observation_id,
 p.observed_at,p.supporting_at,p.proofs,coalesce(s.observation_id,''),
 coalesce(v.dirty,1) OR EXISTS (
 SELECT 1 FROM fabric_evidence_refs r LEFT JOIN observations o USING(collection_id,device_key,observation_id)
 LEFT JOIN private_outputs raw ON raw.observation_id=o.observation_id
 LEFT JOIN bodies body ON body.digest=raw.digest
 WHERE r.device_key=p.device_key AND r.collection_id IN (p.collection_id,cutoff.collection_id)
 AND +r.quality='complete' AND (` + sourceMismatch + ` OR raw.digest IS NOT o.body_sha256 OR length(body.body) IS NOT o.bytes)) OR EXISTS (
 SELECT 1 FROM fabric_index_versions suspect
 JOIN collections prior USING(collection_id)
 JOIN members m USING(collection_id)
 WHERE suspect.dirty<>0 AND suspect.policy=?3 AND m.device_key=p.device_key
 AND (b.collection_id IS NULL OR (coalesce(nullif(prior.finished_at,''),prior.started_at),prior.collection_id)>(b.batch_at,b.collection_id))
 AND (coalesce(nullif(prior.finished_at,''),prior.started_at),prior.collection_id)
 < (coalesce(nullif(cutoff.finished_at,''),cutoff.started_at),cutoff.collection_id)),coalesce(f.status,''),
 EXISTS(SELECT 1 FROM fabric_unverified_cuts u
 WHERE u.policy=p.policy AND u.device_key=p.device_key AND u.rule=p.rule AND u.subject=p.subject
 AND (u.batch_at,u.collection_id)<(coalesce(nullif(cutoff.finished_at,''),cutoff.started_at),cutoff.collection_id)
 AND (b.collection_id IS NULL OR (u.batch_at,u.collection_id)>(b.batch_at,b.collection_id))
 AND (u.scanned=0 OR (?4<>?2 AND (
   NOT EXISTS(SELECT 1 FROM fabric_failure_clocks w WHERE w.policy=u.policy AND w.device_key=u.device_key AND w.rule=u.rule AND w.subject=u.subject AND w.dimension='primary')
   OR EXISTS(SELECT 1 FROM fabric_failure_clocks w JOIN collections held USING(collection_id)
     WHERE w.policy=u.policy AND w.device_key=u.device_key AND w.rule=u.rule AND w.subject=u.subject
     AND (coalesce(nullif(held.finished_at,''),held.started_at),held.collection_id)>=(coalesce(nullif(cutoff.finished_at,''),cutoff.started_at),cutoff.collection_id))
   OR EXISTS(SELECT 1 FROM fabric_closed_risks closed WHERE closed.policy=u.policy AND closed.device_key=u.device_key AND closed.rule=u.rule AND closed.subject=u.subject
     AND (closed.batch_at,closed.collection_id)>(u.batch_at,u.collection_id))
 ))))
 FROM json_each(?1) k CROSS JOIN private_evaluation_rows p
 JOIN collections c ON c.collection_id=p.collection_id
 JOIN collections cutoff ON cutoff.collection_id=?2
 JOIN collections anchor ON anchor.collection_id=?4
 LEFT JOIN fabric_index_versions v ON v.collection_id=p.collection_id AND v.evaluation_id=p.evaluation_id AND v.policy=p.policy
 LEFT JOIN fabric_evaluations f ON f.evaluation_id=p.evaluation_id AND f.subject=p.subject AND f.rule=p.rule
 LEFT JOIN fabric_evidence_refs s ON p.supporting_at<>'' AND s.collection_id=p.collection_id AND s.device_key=p.device_key AND s.dimension='configuration'
 LEFT JOIN fabric_closed_risks b ON b.policy=p.policy AND b.device_key=p.device_key AND b.rule=p.rule AND b.subject=p.subject
 AND (b.batch_at,b.collection_id)=(SELECT r.batch_at,r.collection_id FROM fabric_closed_risks r
 WHERE r.policy=p.policy AND r.device_key=p.device_key AND r.rule=p.rule AND r.subject=p.subject
 AND (r.batch_at,r.collection_id)<(coalesce(nullif(anchor.finished_at,''),anchor.started_at),anchor.collection_id)
 ORDER BY r.batch_at DESC,r.collection_id DESC LIMIT 1)
 WHERE p.status='fail' AND p.policy=?3 AND p.device_key=k.value->>'Device'
 AND p.rule=k.value->>'Rule' AND p.subject=k.value->>'Subject'
 AND (coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)
   < (coalesce(nullif(cutoff.finished_at,''),cutoff.started_at),cutoff.collection_id)
 AND (b.collection_id IS NULL OR (coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)>(b.batch_at,b.collection_id))`

func priorFailures(ctx context.Context, q riskReader, id, anchor string, keys []riskKey, saved map[riskKey]savedWindow) (map[riskKey]failureWindow, error) {
	if len(keys) == 0 {
		return map[riskKey]failureWindow{}, nil
	}
	data, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, failuresBefore, string(data), id, operationalDigest, anchor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[riskKey]failureWindow, len(keys))
	for rows.Next() {
		var o assess.Observation
		var source, evaluation, at, support, proofs, secondary, status string
		var dirty, lost bool
		if err := rows.Scan(&o.DeviceKey, &o.Rule, &o.Subject, &source, &evaluation, &o.ObservationID, &at, &support, &proofs, &secondary, &dirty, &status, &lost); err != nil {
			return nil, err
		}
		o.ObservedAt, _ = time.Parse(time.RFC3339Nano, at)
		o.SupportingAt, _ = time.Parse(time.RFC3339Nano, support)
		o.Evidence, err = environment.DecodeProofs(proofs)
		if err != nil {
			return nil, err
		}
		key := keyOf(&o)
		w := result[key]
		w.lost = w.lost || lost
		if dirty || status != "fail" || extraEvidence(o.Rule, operationalDigest) != "" && o.SupportingAt.IsZero() {
			w.incomplete = true
		}
		w.add(o, source, evaluation, secondary)
		if held := saved[key].latest["primary"]; held.source == source && held.observation == o.ObservationID && held.evaluation == evaluation {
			o.Policy, o.Status = operationalDigest, status
			w.anchor = &o
		}
		result[key] = w
	}
	return result, rows.Err()
}

type recoveryCheck struct {
	index int
	pass  *assess.Observation
}

// Run after closing the page cursor. The read-only VFS uses one connection.
func checkRecoveries(ctx context.Context, db *sql.DB, id, anchor string, checks []recoveryCheck, reject func(int, string)) error {
	if len(checks) == 0 {
		return nil
	}
	keys := make([]riskKey, len(checks))
	for i, c := range checks {
		keys[i] = keyOf(c.pass)
	}
	prior, err := priorFailures(ctx, db, id, anchor, keys, nil)
	if err != nil {
		return err
	}
	for i, c := range checks {
		w := prior[keys[i]]
		if reason := w.veto(c.pass); reason != "" {
			reject(c.index, reason)
		}
	}
	return nil
}
