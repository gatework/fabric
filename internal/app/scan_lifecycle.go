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
 SELECT p.device_key,p.rule,p.subject,p.policy,p.status,p.observed_at,p.supporting_at,coalesce(p.observation_id,''),
 coalesce(s.observation_id,''),coalesce(nullif(c.finished_at,''),c.started_at),
 coalesce(a.status,''),coalesce(a.observed_at,''),coalesce(a.supporting_at,''),
 p.proofs,coalesce(a.proofs,''),
 CASE WHEN p.status='fail' THEN coalesce((SELECT h.first_seen FROM fabric_risk_history h
 WHERE h.policy=p.policy AND h.device_key=p.device_key AND h.rule=p.rule AND h.subject=p.subject
 AND (h.batch_at,h.collection_id)<(coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)
 ORDER BY h.batch_at DESC,h.collection_id DESC LIMIT 1),'') ELSE '' END,
 CASE WHEN p.status='fail' THEN (SELECT count(*) FROM fabric_closed_risks b
 WHERE b.device_key=p.device_key AND b.policy=p.policy AND b.rule=p.rule AND b.subject=p.subject
 AND (b.batch_at,b.collection_id)<(coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id)) ELSE 0 END,
 EXISTS(SELECT 1 FROM fabric_closed_risks b WHERE b.device_key=p.device_key AND b.policy=p.policy AND b.rule=p.rule AND b.subject=p.subject
 AND (b.batch_at,b.collection_id)>=(coalesce(nullif(c.finished_at,''),c.started_at),c.collection_id))
 FROM private_evaluation_rows p
 JOIN collections c USING(collection_id)
 LEFT JOIN fabric_evidence_refs s ON p.supporting_at<>'' AND s.collection_id=p.collection_id
    AND s.device_key=p.device_key AND s.dimension='configuration'
 LEFT JOIN private_evaluation_rows a ON a.evaluation_id=?2 AND a.device_key=p.device_key AND a.subject=p.subject AND a.rule=p.rule AND a.policy=p.policy
 WHERE p.evaluation_id=?1 AND (p.status='fail' OR (p.status='pass' AND a.status='fail') OR EXISTS(
 SELECT 1 FROM fabric_open_risks w WHERE w.policy=p.policy AND w.device_key=p.device_key AND w.rule=p.rule AND w.subject=p.subject))`

type riskEpisode struct {
	closed                                      bool
	row                                         assess.Observation
	proofs, previousProofs                      string
	at, support, secondary, batch               string
	previousStatus, previousAt, previousSupport string
	firstSeen, lastConfirmed                    string
	consecutive, recurrences                    int
	recovered                                   string
}

func advanceRisks(ctx context.Context, tx *sql.Tx, out *ScanResult, now time.Time) error {
	rows, err := tx.QueryContext(ctx, lifecycleCandidates, out.Evaluation, out.Previous)
	if err != nil {
		return err
	}
	defer rows.Close()
	var records []riskEpisode
	var keys []riskKey
	for rows.Next() {
		var r riskEpisode
		p := &r.row
		if err := rows.Scan(&p.DeviceKey, &p.Rule, &p.Subject, &p.Policy, &p.Status, &r.at, &r.support, &p.ObservationID, &r.secondary, &r.batch,
			&r.previousStatus, &r.previousAt, &r.previousSupport, &r.proofs, &r.previousProofs, &r.firstSeen, &r.recurrences, &r.closed); err != nil {
			return err
		}
		records = append(records, r)
		keys = append(keys, keyOf(p))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	saved, err := savedWindows(ctx, tx, out.Collection)
	if err != nil {
		return err
	}
	// A device can be present while the object itself was not observed.
	// Its absence can neither close the episode nor hide intervening failures.
	for k, w := range saved {
		if w.absent {
			keys = append(keys, k)
			records = append(records, riskEpisode{row: assess.Observation{
				DeviceKey: k.Device, Rule: k.Rule, Subject: k.Subject, Policy: operationalDigest, Status: "unknown",
			}})
		}
	}
	prior, err := priorFailures(ctx, tx, out.Collection, out.Collection, keys, saved)
	if err != nil {
		return err
	}
	sources := make(recoverySources)
	for i, k := range keys {
		if err := records[i].advance(ctx, tx, out, now, prior[k], saved[k]); err != nil {
			return err
		}
		if r := &records[i]; r.recovered != "" {
			sources.add(r.row.ObservationID, r.secondary)
			for _, proof := range r.row.Evidence {
				sources.add(proof.ObservationID)
			}
			for _, c := range prior[k].latest {
				sources.add(c.observation)
			}
			for _, c := range saved[k].latest {
				sources.add(c.observation)
			}
		}
	}
	// A failed check rolls back closures, holds and receipts together.
	return sources.verify(ctx, tx)
}

func (r *riskEpisode) observation(status, at, support string) assess.Observation {
	o := r.row
	o.Status = status
	o.ObservedAt, _ = time.Parse(time.RFC3339Nano, at)
	o.SupportingAt, _ = time.Parse(time.RFC3339Nano, support)
	return o
}

func (r *riskEpisode) advance(ctx context.Context, tx *sql.Tx, out *ScanResult, now time.Time, window failureWindow, saved savedWindow) error {
	current := r.observation(r.row.Status, r.at, r.support)
	key := keyOf(&current)
	active := len(saved.latest) > 0
	if active {
		// The open episode is durable. A retained receipt might predate
		// its last closure, or arrive out of chronological order.
		r.firstSeen, r.lastConfirmed = saved.firstSeen, saved.lastConfirmed
		r.consecutive, r.recurrences = saved.consecutive, saved.recurrences
	}
	var err error
	current.Evidence, err = environment.DecodeProofs(r.proofs)
	if err != nil {
		return err
	}
	r.row.Evidence = current.Evidence
	if current.Status != "fail" {
		ok, err := r.canRecover(out, now, &current, window, saved)
		if err != nil {
			return err
		}
		if !ok {
			// A veto or unknown result still witnessed the intervening
			// failures. Protect their maxima without inventing a scan.
			if !active || r.closed || window.incomplete || window.lost {
				return nil
			}
			window.merge(saved)
			return key.replaceClocks(ctx, tx, saved.failureWindow, window)
		}
		if err := r.closeRisk(ctx, tx, out, key, saved); err != nil {
			return err
		}
	} else {
		if r.closed {
			return nil
		}
		window.merge(saved)
		confirmed := !active || window.veto(&current) == "" && window.anchor != nil &&
			assess.ComparePair(window.anchor, &current).State == "persistent"
		window.add(current, out.Collection, out.Evaluation, r.secondary)
		if window.incomplete {
			return errEvaluationMismatch
		}
		if err := key.replaceClocks(ctx, tx, saved.failureWindow, window); err != nil {
			return err
		}
		if !confirmed {
			return nil
		}
		r.confirm(out, saved)
		if _, err := tx.ExecContext(ctx, recordOpen, current.Policy, key.Device, key.Rule, key.Subject, r.firstSeen, r.lastConfirmed, r.consecutive, r.recurrences); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO fabric_risk_history VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		out.Collection, out.Evaluation, r.row.Policy, r.row.DeviceKey, r.row.Rule, r.row.Subject, r.firstSeen, r.lastConfirmed,
		r.consecutive, r.recurrences, r.recovered, r.row.ObservationID, r.secondary, r.at, r.support, r.batch)
	return err
}

func (r *riskEpisode) closeRisk(ctx context.Context, tx *sql.Tx, out *ScanResult, key riskKey, saved savedWindow) error {
	if err := key.replaceClocks(ctx, tx, saved.failureWindow, failureWindow{}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, recordClosure, r.row.Policy, key.Device, key.Rule, key.Subject, r.batch, out.Collection); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM fabric_open_risks WHERE policy=? AND device_key=? AND rule=? AND subject=?", r.row.Policy, key.Device, key.Rule, key.Subject); err != nil {
		return err
	}
	r.recovered = r.at
	out.Recovered++
	return nil
}

const recordOpen = `INSERT INTO fabric_open_risks VALUES(?,?,?,?,?,?,?,?)
 ON CONFLICT(policy,device_key,rule,subject) DO UPDATE SET first_seen=excluded.first_seen,last_confirmed=excluded.last_confirmed,
 consecutive=excluded.consecutive,recurrences=excluded.recurrences`

const recordClosure = `INSERT INTO fabric_closed_risks VALUES(?,?,?,?,?,?)`

func (r *riskEpisode) canRecover(out *ScanResult, now time.Time, current *assess.Observation, window failureWindow, saved savedWindow) (bool, error) {
	if current.Status != "pass" {
		return false, nil
	}
	decision := assess.ComparePair(window.anchor, current).Current(now, riskMaxAge)
	if !saved.newer && !r.closed && decision.State == "resolved" && window.veto(current) == "" && saved.veto(current) == "" {
		return true, nil
	}
	if r.previousStatus == "fail" && out.Changes["resolved"] > 0 {
		previous := r.observation(r.previousStatus, r.previousAt, r.previousSupport)
		var err error
		previous.Evidence, err = environment.DecodeProofs(r.previousProofs)
		if err != nil {
			return false, err
		}
		if assess.ComparePair(&previous, current).State == "resolved" {
			out.Changes["resolved"]--
			out.Changes["incomparable"]++
		}
	}
	if decision.Reason == "stale_evidence" || decision.Reason == "future_evidence" {
		out.StaleEvidence++
	}
	return false, nil
}

func (w *failureWindow) merge(saved savedWindow) {
	for _, c := range saved.latest {
		w.include(c)
	}
}

func (r *riskEpisode) confirm(out *ScanResult, saved savedWindow) {
	if r.firstSeen == "" {
		r.firstSeen = r.at
	}
	if len(saved.latest) == 0 && r.recurrences > 0 {
		out.Reopened++
	}
	primary := saved.latest["primary"]
	if primary.evaluation != out.Previous || primary.at.Format("2006-01-02T15:04:05.000000000Z") != saved.lastConfirmed {
		r.consecutive = 0
	}
	r.consecutive++
	r.lastConfirmed = r.at
}
