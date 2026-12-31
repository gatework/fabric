package app

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/review"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// Compare in one generation. Join on stable subject AND rule. A missing peer
// or reassigned forwarding domain is incomparable, never an implicit pass.
func (r *reader) compare(ctx context.Context) error {
	if r.q.Before == "" || r.q.After == "" || r.q.Before == r.q.After {
		return op.ErrArguments
	}
	return environment.Read(ctx, r.path, func(db *sql.DB) error {
		var indexed bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='fabric_batches')").Scan(&indexed); err != nil {
			return err
		}
		if !indexed {
			return errNotIndexed
		}
		var a, b reader
		var batchAt [2]string
		for i, item := range []struct {
			side *reader
			id   string
		}{{&a, r.q.Before}, {&b, r.q.After}} {
			s := item.side
			*s = *r
			err := db.QueryRowContext(ctx, `SELECT h.collection_id,coalesce(nullif(c.finished_at,''),c.started_at)
 FROM private_evaluation_headers h JOIN fabric_batches b USING(collection_id)
 JOIN collections c USING(collection_id) WHERE h.evaluation_id=?`, item.id).Scan(&s.q.Collection, &batchAt[i])
			if errors.Is(err, sql.ErrNoRows) {
				return environment.ErrReplayUnavailable
			}
			if err != nil {
				return err
			}
			if i > 0 {
				s.priorInventory = a.priorInventory
			}
			s.q.Evaluation = item.id
			s.q.Subject = ""
			if err := s.selectMembers(ctx, db); err != nil {
				return err
			}
			s.page = emptyPage(s.q.Collection)
			if err := s.comparisonCoverage(ctx, db, r.q.Subject); err != nil {
				return err
			}
			if s.page.GapCount > 0 {
				r.page.Coverage = "partial"
				r.page.GapCount += s.page.GapCount
				r.page.Gaps = append(r.page.Gaps, s.page.Gaps[:min(8-len(r.page.Gaps), len(s.page.Gaps))]...)
			}
		}
		// Match the ledger's batch order, including the tie-breaker. A
		// newer device sample alone cannot put a batch after its anchor.
		r.batchNotNewer = !batchAdvances(a.q.Collection, b.q.Collection, batchAt[0], batchAt[1])
		return r.compareMembers(ctx, db, a, b)
	})
}

func (r *reader) compareMembers(ctx context.Context, db *sql.DB, a, b reader) error {
	if r.q.Subject != "" {
		r.keys = slices.Concat(a.keys, b.keys)
	}
	r.digest = a.cursorScope() + "|" + b.cursorScope()
	r.unrestricted = true
	r.devices = maps.Clone(a.devices)
	maps.Copy(r.devices, b.devices)
	r.page.Collection = b.q.Collection
	r.page.Evaluation = r.q.After
	r.page.BeforePolicy, r.page.Policy = a.policy, b.policy
	r.sameBatch = a.q.Collection == b.q.Collection
	// Byte-budget retries must use the same authorized view of both sides.
	// A structural blocker can replace a gap in a full sample on any attempt.
	return r.fitPage(ctx, func() error {
		r.page.Gaps = slices.Clone(r.page.Gaps)
		return r.comparePage(ctx, db, a, b)
	})
}

func (r *reader) comparePage(ctx context.Context, db *sql.DB, a, b reader) error {
	if a.policy != "" && a.policy == b.policy && r.q.Cursor == "" && a.unrestricted && b.unrestricted {
		healthy, err := allPairsHealthy(ctx, db, r.q.Before, r.q.After)
		if err != nil || healthy {
			return err
		}
	}
	if err := r.transitions(ctx, db, a, b); err != nil {
		return err
	}
	if err := r.support(ctx, db, a.q.Collection, a.keys); err != nil {
		return err
	}
	if a.q.Collection == b.q.Collection {
		return nil
	}
	return r.support(ctx, db, b.q.Collection, b.keys)
}

// A unique match for every old row and equal cardinalities prove that
// neither side is missing a subject. The private table stores fixed-width
// UTC clocks, so the comparison preserves nanoseconds. Skip projection
// joins only for an entirely healthy, strictly advancing pair of batches.
func allPairsHealthy(ctx context.Context, db *sql.DB, before, after string) (bool, error) {
	const query = `SELECT CASE WHEN EXISTS (SELECT 1 FROM private_evaluation_evidence WHERE evaluation_id IN (?1,?2)) OR EXISTS (
 SELECT 1 FROM private_evaluations a LEFT JOIN private_evaluations b
 ON b.evaluation_id=?2 AND b.device_key=a.device_key AND b.rule=a.rule AND b.subject=a.subject
 WHERE a.evaluation_id=?1 AND (a.status<>'pass' OR b.status IS NOT 'pass'
 OR a.observed_at='' OR b.observed_at<=a.observed_at
 OR (a.supporting_at='' AND b.supporting_at<>'')
 OR (a.supporting_at<>'' AND b.supporting_at<=a.supporting_at)))
 THEN 0 ELSE (SELECT count(*) FROM private_evaluations WHERE evaluation_id=?1)
 = (SELECT count(*) FROM private_evaluations WHERE evaluation_id=?2) END`
	var healthy bool
	err := db.QueryRowContext(ctx, query, before, after).Scan(&healthy)
	return healthy, err
}

// A subject may exist on only one side. Its absence must not broaden the
// other side's coverage to the rest of the environment.
func (r *reader) comparisonCoverage(ctx context.Context, db *sql.DB, subject string) error {
	if subject != "" {
		r.unrestricted = false
		key, err := r.deviceKey(subject)
		if errors.Is(err, environment.ErrReplayUnavailable) {
			r.keys = []string{}
			return nil
		}
		if err != nil {
			return err
		}
		r.keys = []string{key}
		r.q.Subject = subject
	}
	return r.coverage(ctx, db)
}

// Walk the newer rows and only unmatched older rows. Keep the seek
// predicate on both branches so advancing a page never replays its prefix.
const observedPairs = `WITH pairs AS (
 SELECT y.seq pos,y.collection_id cid,y.subject obj,y.rule,y.severity,x.status old,y.status new,
 x.dimension xd,y.dimension yd FROM fabric_evaluations y
 LEFT JOIN fabric_evaluations x ON x.evaluation_id=?1 AND x.subject=y.subject AND x.rule=y.rule
 WHERE y.evaluation_id=?2 AND y.seq>?5)`

const missingPairs = `WITH pairs AS (
 SELECT x.seq pos,x.collection_id cid,x.subject obj,x.rule,x.severity,x.status old,NULL new,x.dimension xd,NULL yd
 FROM fabric_evaluations x WHERE x.evaluation_id=?1 AND x.seq>?5
 AND NOT EXISTS(SELECT 1 FROM fabric_evaluations y WHERE y.evaluation_id=?2 AND y.subject=x.subject AND y.rule=x.rule))`

const transitionBody = `
 SELECT p.pos,` + objectColumns + `,p.rule,p.severity,coalesce(p.old,''),coalesce(p.new,''),
 coalesce(e.observed_at,''),coalesce(f.observed_at,''),coalesce(e.observation_id,''),coalesce(f.observation_id,''),
 coalesce(e.dimension,''),coalesce(f.dimension,''),coalesce(e.quality,''),coalesce(f.quality,''),coalesce(e.identity,''),coalesce(f.identity,''),
 coalesce(a.supporting_at,''),coalesce(b.supporting_at,''),coalesce(a.proofs,''),coalesce(b.proofs,'')
 FROM pairs p JOIN fabric_objects o ON o.collection_id=p.cid AND o.subject=p.obj
 LEFT JOIN fabric_evidence_refs e ON e.device_key=o.device_key AND e.collection_id=?3 AND e.dimension=p.xd
 LEFT JOIN fabric_evidence_refs f ON f.device_key=o.device_key AND f.collection_id=?4 AND f.dimension=p.yd
 LEFT JOIN private_evaluation_rows a ON a.evaluation_id=?1 AND a.device_key=o.device_key AND a.rule=p.rule AND a.subject=p.obj
 LEFT JOIN private_evaluation_rows b ON b.evaluation_id=?2 AND b.device_key=o.device_key AND b.rule=p.rule AND b.subject=p.obj
 WHERE (p.old IS NULL OR ?6 IS NULL OR o.device_key IN (SELECT value FROM json_each(?6)))
 AND (p.new IS NULL OR ?7 IS NULL OR o.device_key IN (SELECT value FROM json_each(?7)))
 AND (?8='' OR o.vrf=?8) AND (?9=0 OR o.vlan=?9) AND (?10=0 OR o.vni=?10)
 AND (?11='' OR o.device_key=?11)
 AND (?13='' OR p.rule=?13)
 AND NOT coalesce((?12=1 AND p.rule<>'fabric.switch_scale' AND p.old='pass' AND p.new='pass'
  AND a.observed_at<>'' AND b.observed_at>a.observed_at
  AND ((coalesce(a.supporting_at,'')='' AND coalesce(b.supporting_at,'')='')
       OR (a.supporting_at<>'' AND b.supporting_at>a.supporting_at))),0)
 ORDER BY p.pos`

func (r *reader) transitions(ctx context.Context, db *sql.DB, a, b reader) error {
	seq, err := r.position()
	if err != nil {
		return err
	}
	// Reserve space for envelope metadata and gaps. fitPage still enforces
	// the actual 48 KiB limit after all evidence references are attached.
	remaining := 44 << 10
	r.page.Findings = make([]Finding, 0, min(r.limit, 35))
	r.page.Evidence = make([]EvidenceRef, 0, 2*cap(r.page.Findings))
	// The low bit indicates the old-only phase. This avoids materializing
	// both batches in a UNION and preserves a seek position in either stream.
	if seq&1 == 0 {
		if err := r.transitionPage(ctx, db, a, b, observedPairs, seq, &remaining); err != nil || r.page.NextCursor != "" {
			return err
		}
		seq = 1
	}
	return r.transitionPage(ctx, db, a, b, missingPairs, seq, &remaining)
}

func (r *reader) transitionPage(ctx context.Context, db *sql.DB, a, b reader, pairs string, cursor int64, remaining *int) error {
	seq, phase := cursor>>1, cursor&1
	q := r.q
	rows, err := r.transitionRows(ctx, db, a, b, pairs, seq)
	if err != nil {
		return err
	}
	defer rows.Close()
	var checks []recoveryCheck
	var obj objectRow
	var next int64
	var rule, sev, old, current, oldID, newID, oldSupport, newSupport, oldProofs, newProofs string
	var e, f EvidenceRef
	fields := append([]any{&next}, obj.scan()...)
	fields = append(fields, &rule, &sev, &old, &current, &e.ObservedAt, &f.ObservedAt, &oldID, &newID, &e.Dimension, &f.Dimension, &e.Quality, &f.Quality, &e.Identity, &f.Identity, &oldSupport, &newSupport, &oldProofs, &newProofs)
	for rows.Next() {
		if err := rows.Scan(fields...); err != nil {
			return err
		}
		before := transitionObservation(obj, rule, old, e.ObservedAt, oldSupport, a.policy)
		after := transitionObservation(obj, rule, current, f.ObservedAt, newSupport, b.policy)
		t, history, err := r.compareObservations(before, after, oldProofs, newProofs)
		if err != nil {
			return err
		}
		if t.State == "" {
			continue
		}
		sub := r.publish(obj)
		if q.Subject != "" && sub.ID != q.Subject && sub.Scope.Device != q.Subject {
			continue
		}
		*remaining -= transitionSize(t)
		if len(r.page.Findings) == min(r.limit, 35) || *remaining < 0 {
			r.page.NextCursor = r.cursor(seq<<1 | phase)
			break
		}
		seq = next
		if current == "" {
			current = "unknown"
		}
		if t.State == "incomparable" {
			r.gap(Gap{Code: "incomparable", Subject: sub.ID, Reason: t.Reason})
		}
		e.Collection = a.q.Collection
		ids := r.attach(obj.key, oldID, e)
		f.Collection = b.q.Collection
		if newID != oldID {
			ids = append(ids, r.attach(obj.key, newID, f)...)
		}

		if t.State == "resolved" {
			checks = append(checks, recoveryCheck{len(r.page.Findings), after})
		}
		r.page.Findings = append(r.page.Findings, Finding{Subject: sub, Rule: rule, Severity: sev, Verdict: current, Historical: history, Transition: t.State, Reason: t.Reason, EvidenceIDs: ids})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return checkRecoveries(ctx, db, b.q.Collection, a.q.Collection, checks, func(index int, reason string) {
		f := &r.page.Findings[index]
		f.Historical, f.Transition, f.Reason = "resolved", "incomparable", reason
		r.gap(Gap{Code: "incomparable", Subject: f.Subject.ID, Reason: reason})
	})
}

func (r *reader) preview(ctx context.Context, db *sql.DB) error {
	p := &Preview{Change: r.q.Change, Disposition: "blocked", Reason: "evidence_unavailable"}
	r.page.Preview = p
	if r.q.Source == "" || r.q.Target == "" || r.q.Source == r.q.Target {
		return op.ErrArguments
	}
	ref := environment.CollectionRef{Environment: r.q.Environment, Module: "fabric", ID: r.q.Collection}
	var switches [2]*device.Switch
	var req review.Increment
	for i, id := range []string{r.q.Source, r.q.Target} {
		k, err := r.deviceKey(id)
		if err != nil || r.devices[k] != id {
			return environment.ErrReplayUnavailable
		}
		m, err := environment.PinnedMemberInView(ctx, db, ref, k)
		if err != nil {
			return err
		}
		if allow := op.DeviceAuthorization(ctx); allow != nil && !allow("fabric", m.Device) {
			return op.ErrDenied
		}
		sw := rebuildSwitch(ctx, m)
		cfg, pos := commandProof(&m.Member, sw, m.Proofs, device.DimConfig)
		if cfg.quality != "complete" || !sw.Configured() || !sw.Config.MatchesIdentity(m.Device.Name, m.Device.Mgmt) {
			return nil
		}
		r.attach(k, environment.ObservationID(ref.ID, k, pos), EvidenceRef{Dimension: string(device.DimConfig), Identity: cfg.identity, Quality: cfg.quality, ObservedAt: cfg.at.Format(time.RFC3339Nano)})
		switches[i] = sw
		if i == 0 {
			req.SourceID = m.Device.ID
		} else {
			req.Device = m.Device
		}
	}
	src, err := review.NewSource(switches[0], fabric.VNI(r.q.VNI))
	if errors.Is(err, review.ErrSource) {
		p.Reason = "source_unconfirmed"
		return nil
	}
	if err != nil {
		return err
	}
	req.Source, req.Target, req.Kind, req.Created = src, switches[1], review.Kind(r.q.Change), r.now
	candidate, err := review.PlanIncrement(ctx, req)
	if err != nil {
		return err
	}
	p.Disposition, p.Reason, p.VLAN = string(candidate.Status), candidate.Reason, int(candidate.VLAN)
	return r.previewRuntime(ctx, db, switches, p)
}

func rebuildSwitch(ctx context.Context, m environment.VerifiedMember) *device.Switch {
	return nxos.Assemble(ctx, switchIdentity(m), nxos.Outputs(ctx, m.Capture))
}

func switchIdentity(m environment.VerifiedMember) device.Identity {
	d := m.Device
	role, _ := fabric.ParseRole(d.Role)
	return device.Identity{Name: d.Name, Mgmt: d.Mgmt, Region: d.Site, Role: role}
}

// Never turn a missing side of a comparison into a positive observation.
func transitionObservation(obj objectRow, rule, state, at, support, policy string) *assess.Observation {
	if state == "" {
		return nil
	}
	stamp, _ := time.Parse(time.RFC3339Nano, at)
	var extra time.Time
	if support != "" {
		extra, _ = time.Parse(time.RFC3339Nano, support)
	}
	return &assess.Observation{DeviceKey: obj.key, Subject: obj.subject, Rule: rule, Policy: policy, Status: state, ObservedAt: stamp, SupportingAt: extra}
}

func (r *reader) compareObservations(before, after *assess.Observation, oldProofs, newProofs string) (assess.Transition, string, error) {
	var err error
	if before != nil {
		before.Evidence, err = environment.DecodeProofs(oldProofs)
		if err != nil {
			return assess.Transition{}, "", err
		}
	}
	if after != nil {
		after.Evidence, err = environment.DecodeProofs(newProofs)
		if err != nil {
			return assess.Transition{}, "", err
		}
	}
	historical := assess.ComparePair(before, after)
	current := currentTransition(historical, r.now, r.batchNotNewer)
	if current.State != historical.State {
		return current, historical.State, nil
	}
	return current, "", nil
}

// Estimate a compact finding plus one EvidenceRef and its ID per dimension.
// Without this estimate a full page of port comparisons is read twice.
func transitionSize(t assess.Transition) int {
	size := 512
	for _, o := range []*assess.Observation{t.Before, t.After} {
		if o == nil {
			continue
		}
		size += 380 * (1 + len(o.Evidence))
		if !o.SupportingAt.IsZero() {
			size += 380
		}
	}
	return size
}

func (r *reader) transitionRows(ctx context.Context, db *sql.DB, a, b reader, pairs string, seq int64) (*sql.Rows, error) {
	q := r.q
	var err error
	var device string
	if q.Subject != "" {
		device, err = r.deviceKey(q.Subject)
		if err != nil {
			return nil, err
		}
	}
	return db.QueryContext(ctx, pairs+transitionBody, q.Before, q.After, a.q.Collection, b.q.Collection, seq, a.selection(), b.selection(), q.VRF, q.VLAN, q.VNI, device, a.policy != "" && a.policy == b.policy, q.Rule)
}
