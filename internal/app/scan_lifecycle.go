package app

import (
	"context"
	"database/sql"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/store/environment"
)

// Keep the last failure across gaps and stale passes. An unchanged healthy
// object with no open episode needs neither a lifecycle row nor a Go object.
// Pin chronology to the batch, never to the order in which scans arrived.
const lifecycleCandidates = `
 SELECT p.device_key,p.rule,p.subject,p.policy,p.status,p.observed_at,p.supporting_at,p.observation_id,
 coalesce(s.observation_id,''),coalesce(nullif(c.finished_at,''),c.started_at),
 coalesce(a.status,''),coalesce(a.observed_at,''),coalesce(a.supporting_at,''),
 coalesce(l.evaluation_id,''),coalesce(l.first_seen,''),coalesce(l.last_confirmed,''),coalesce(l.consecutive,0),
 coalesce(l.recurrences,0),coalesce(l.recovered_at,''),coalesce(l.observed_at,''),coalesce(l.supporting_at,''),p.proofs,coalesce(a.proofs,''),coalesce(z.proofs,'')
 FROM private_evaluation_rows p
 JOIN collections c USING(collection_id)
 LEFT JOIN fabric_evidence_refs s ON p.supporting_at<>'' AND s.collection_id=p.collection_id
    AND s.device_key=p.device_key AND s.dimension='configuration'
 LEFT JOIN private_evaluation_rows a ON a.evaluation_id=?2 AND a.device_key=p.device_key AND a.subject=p.subject AND a.rule=p.rule AND a.policy=p.policy
 LEFT JOIN fabric_risk_history l ON l.device_key=p.device_key AND l.subject=p.subject AND l.rule=p.rule AND l.evaluation_id=(
 SELECT h.evaluation_id FROM fabric_risk_history h WHERE h.policy=p.policy AND h.device_key=p.device_key
    AND h.rule=p.rule AND h.subject=p.subject
    AND (h.batch_at,h.collection_id)<(coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)
 ORDER BY h.batch_at DESC,h.collection_id DESC LIMIT 1)
 LEFT JOIN private_evaluation_rows z ON z.evaluation_id=l.evaluation_id AND z.device_key=l.device_key AND z.rule=l.rule AND z.subject=l.subject
 WHERE p.evaluation_id=?1 AND (p.status='fail' OR (p.status='pass' AND (l.recovered_at='' OR a.status='fail')))`

type riskEpisode struct {
	row                                         assess.Observation
	proofs, previousProofs, lastProofs          string
	at, support, secondary, batch               string
	previousStatus, previousAt, previousSupport string
	lastID, firstSeen, lastConfirmed            string
	consecutive, recurrences                    int
	recovered, lastAt, lastSupport              string
}

func advanceRisks(ctx context.Context, tx *sql.Tx, out *ScanResult, now time.Time) error {
	rows, err := tx.QueryContext(ctx, lifecycleCandidates, out.Evaluation, out.Previous)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r riskEpisode
		p := &r.row
		if err := rows.Scan(&p.DeviceKey, &p.Rule, &p.Subject, &p.Policy, &p.Status, &r.at, &r.support, &p.ObservationID, &r.secondary, &r.batch,
			&r.previousStatus, &r.previousAt, &r.previousSupport, &r.lastID, &r.firstSeen, &r.lastConfirmed, &r.consecutive, &r.recurrences, &r.recovered, &r.lastAt, &r.lastSupport, &r.proofs, &r.previousProofs, &r.lastProofs); err != nil {
			return err
		}
		if err := r.advance(ctx, tx, out, now); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *riskEpisode) observation(status, at, support string) assess.Observation {
	o := r.row
	o.Status = status
	o.ObservedAt, _ = time.Parse(time.RFC3339Nano, at)
	o.SupportingAt, _ = time.Parse(time.RFC3339Nano, support)
	return o
}

func (r *riskEpisode) advance(ctx context.Context, tx *sql.Tx, out *ScanResult, now time.Time) error {
	current := r.observation(r.row.Status, r.at, r.support)
	last := r.observation("fail", r.lastAt, r.lastSupport)
	var err error
	current.Evidence, err = environment.DecodeProofs(r.proofs)
	if err != nil {
		return err
	}
	last.Evidence, err = environment.DecodeProofs(r.lastProofs)
	if err != nil {
		return err
	}
	transition := assess.ComparePair(&last, &current)
	if r.row.Status == "pass" {
		previous := r.observation(r.previousStatus, r.previousAt, r.previousSupport)
		previous.Evidence, err = environment.DecodeProofs(r.previousProofs)
		if err != nil {
			return err
		}
		history := assess.ComparePair(&previous, &current)
		decision := transition.Current(now, riskMaxAge)
		if r.lastID == "" || r.recovered != "" || decision.State != "resolved" {
			if history.State == "resolved" {
				out.Changes["resolved"]--
				out.Changes["incomparable"]++
			}
			if decision.Reason == "stale_evidence" || decision.Reason == "future_evidence" {
				out.StaleEvidence++
			}
			return nil
		}
		r.recovered = r.at
		out.Recovered++
	} else {
		if r.lastID != "" && transition.State != "persistent" {
			return nil
		}
		if r.firstSeen == "" {
			r.firstSeen = r.at
		}
		if r.recovered != "" {
			r.recurrences++
			out.Reopened++
		}
		if r.lastID != out.Previous || r.recovered != "" {
			r.consecutive = 0
		}
		r.consecutive++
		r.lastConfirmed = r.at
		r.recovered = ""
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO fabric_risk_history VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		out.Collection, out.Evaluation, r.row.Policy, r.row.DeviceKey, r.row.Rule, r.row.Subject, r.firstSeen, r.lastConfirmed,
		r.consecutive, r.recurrences, r.recovered, r.row.ObservationID, r.secondary, r.at, r.support, r.batch)
	return err
}
