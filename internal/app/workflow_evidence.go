package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func workflowDimensions(task string) []evidence.Dimension {
	switch task {
	case "impact":
		return slices.DeleteFunc(MaintenanceDimensions(), func(d evidence.Dimension) bool { return d == device.DimLLDP })
	case "locate":
		return LocateDimensions()
	case "peers":
		// Count one discovery requirement even when both tables were collected.
		return slices.DeleteFunc(assure.PeerDimensions(), func(d evidence.Dimension) bool { return d == device.DimLLDP })
	case "gateway":
		return assure.GatewayDimensions()
	default:
		return device.Dimensions()
	}
}

// Keep the complete list outside the bounded evidence sample. Only known
// probes can become a preview. Configuration is always a prerequisite.
func (r *reader) needProbe(subject, dimension string) {
	if r.refreshGaps == nil || subject == "" || dimension != "lldp" && !slices.Contains(device.Dimensions(), evidence.Dimension(dimension)) {
		return
	}
	dims := r.refreshGaps[subject]
	if len(dims) == 0 {
		dims = []string{string(device.DimConfig)}
	}
	if !slices.Contains(dims, dimension) {
		dims = append(dims, dimension)
	}
	r.refreshGaps[subject] = dims
}

func (w *WorkflowResult) checkEvidence(ctx context.Context, db *sql.DB, r *reader, q *WorkflowRequest) error {
	canCompare := false
	if q.Previous != "" {
		var err error
		canCompare, err = w.sameSelection(ctx, db, r, *q)
		if err != nil {
			return err
		}
	}
	dims := workflowDimensions(q.Task)
	queryDims := dims
	if slices.Contains(dims, device.DimCDP) {
		queryDims = append(slices.Clone(dims), device.DimLLDP)
	}
	raw, _ := json.Marshal(queryDims)
	before := ""
	if canCompare {
		before = q.Previous
	}
	rows, err := db.QueryContext(ctx, `SELECT a.device_key,a.dimension,a.quality,a.observed_at,coalesce(b.quality,''),coalesce(b.observed_at,'')
 FROM fabric_evidence_refs a LEFT JOIN fabric_evidence_refs b ON b.collection_id=?1 AND a.device_key=b.device_key AND a.dimension=b.dimension
 WHERE a.collection_id=?2 AND (?3 IS NULL OR a.device_key IN (SELECT value FROM json_each(?3))) AND a.dimension IN (SELECT value FROM json_each(?4))
 ORDER BY a.device_key,a.dimension`, before, q.Collection, r.selection(), string(raw))
	if err != nil {
		return err
	}
	defer rows.Close()
	a := workflowAssessment{canCompare: canCompare, missingPrior: w.Verification.ComparisonReason == "previous_incomplete", oldest: make(map[string]time.Time, len(r.keys))}
	neighbors := make(map[string]neighborProof)
	for rows.Next() {
		var k, d, quality, clock, prior, previous string
		if err := rows.Scan(&k, &d, &quality, &clock, &prior, &previous); err != nil {
			return err
		}
		if d == "lldp" || d == "cdp" {
			p := neighborProof{d, quality, clock, prior, previous}
			if prev, ok := neighbors[k]; !ok || p.prefer(prev, r.now) {
				neighbors[k] = p
			}
			continue
		}
		a.observe(r, k, d, quality, clock, prior, previous)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(neighbors)) {
		p := neighbors[k]
		// Projection 4/5 did not index LLDP. Use a verified raw proof for
		// current state only, without attributing a CDP history to it.
		if p.dim == "cdp" && !p.fresh(r.now) {
			for _, t := range r.taskProofs[r.deviceID(k)] {
				if t.dim == device.DimLLDP && t.proof.quality == "complete" {
					p = neighborProof{dim: "lldp", quality: t.proof.quality, clock: t.proof.at.Format(time.RFC3339Nano)}
					break
				}
			}
		}
		a.observe(r, k, p.dim, p.quality, p.clock, p.prior, p.previous)
	}
	if err := a.checkChanges(ctx, q, r, dims); err != nil {
		return err
	}
	w.applyAssessment(r, q, a, len(dims))
	return nil
}

type neighborProof struct {
	dim, quality, clock, prior, previous string
}

func (p neighborProof) fresh(now time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, p.clock)
	return p.quality == "complete" && err == nil && !at.After(now) && now.Sub(at) <= riskMaxAge
}

func (p neighborProof) prefer(other neighborProof, now time.Time) bool {
	if fresh := p.fresh(now); fresh != other.fresh(now) {
		return fresh
	}
	if complete := p.quality == "complete"; complete != (other.quality == "complete") {
		return complete
	}
	return p.dim == "lldp"
}

type workflowAssessment struct {
	seen                                         int
	oldest                                       map[string]time.Time
	stale, invalidated, pending                  bool
	canCompare, advanced, missingPrior, reversed bool
}

func (a *workflowAssessment) observe(r *reader, k, d, quality, clock, prior, previous string) {
	a.seen++
	if quality == "not_applicable" {
		if prior != "not_applicable" {
			a.missingPrior = true
		}
		return
	}
	if quality != "complete" {
		r.needProbe(r.deviceID(k), d)
		return
	}
	at, e := time.Parse(time.RFC3339Nano, clock)
	if first, ok := a.oldest[k]; !ok || at.Before(first) {
		a.oldest[k] = at
	}
	if e != nil || at.After(r.now) || r.now.Sub(at) > riskMaxAge {
		a.stale = true
		r.needProbe(r.deviceID(k), d)
		return
	}
	if a.canCompare {
		old, e := time.Parse(time.RFC3339Nano, previous)
		switch {
		case prior != "complete" || e != nil || old.IsZero():
			a.missingPrior = true
		case !at.After(old):
			a.reversed = true
		default:
			a.advanced = true
		}
	}
}

func (a *workflowAssessment) checkChanges(ctx context.Context, q *WorkflowRequest, r *reader, dims []evidence.Dimension) error {
	var err error
	// Long projections can overlap a write. Reload after reading the task
	// evidence, including when resuming a previously issued reference.
	if q.changeRoot != "" {
		q.boundaries, err = environment.ReadBoundaries(ctx, q.changeRoot)
		if err != nil {
			return err
		}
	}
	// An unresolved write prevents even fresh evidence from establishing current
	// state. Do not propose a collection as a way to resolve an open execution.
	for _, k := range r.keys {
		switch q.boundaries.Reason(k, a.oldest[k]) {
		case "change_pending":
			delete(r.refreshGaps, r.deviceID(k))
			a.pending = true
		case "change_invalidated":
			a.invalidated = true
			for _, dim := range dims {
				r.needProbe(r.deviceID(k), string(dim))
			}
		}
	}
	return nil
}

func (w *WorkflowResult) applyAssessment(r *reader, q *WorkflowRequest, a workflowAssessment, dimCount int) {
	if a.seen != len(r.keys)*dimCount {
		w.block("observation_set_incomplete")
	}
	if a.stale {
		w.block("stale_or_future_evidence")
	}
	if a.invalidated {
		w.block("change_invalidated")
	}
	if a.pending {
		w.block("change_pending")
	}
	if a.pending || a.invalidated {
		// Findings remain visible as sampled facts but no longer confirm a live state.
		w.Unknown += w.Confirmed
		w.Confirmed = 0
		w.markHistoricalEvidence(r, q.boundaries)
		if w.Review != nil {
			w.Review.Verdict = "unknown"
			if w.Review.CurrentCode != "" {
				w.Review.CurrentCode = "unknown"
			}
		}
	}
	if len(r.refreshGaps) > 0 && w.Coverage == "complete" {
		w.block("missing_dimensions")
	}
	if q.Previous != "" {
		switch {
		case w.Coverage != "complete":
			w.Verification.ComparisonReason = "current_incomplete"
		case !a.canCompare || a.reversed:
			w.Verification.ComparisonReason = "scope_or_clock_mismatch"
			w.block("incomparable_evidence")
		case a.missingPrior || !a.advanced:
			// A newly complete sample can stand alone. A missing baseline cannot
			// establish a transition, even after the original gap has been closed.
			w.Verification.ComparisonReason = "previous_incomplete"
		default:
			w.Verification.Comparison = "recomputed"
		}
	}
	w.downgradeReview()
}

func (w *WorkflowResult) markHistoricalEvidence(r *reader, b environment.Boundaries) {
	byID := make(map[string]string)
	for _, key := range r.keys {
		if _, ok := b[key]; ok {
			byID[r.deviceID(key)] = key
		}
	}
	for i, ref := range w.Evidence {
		key, ok := byID[ref.Device]
		if !ok {
			continue
		}
		at, _ := time.Parse(time.RFC3339Nano, ref.ObservedAt)
		if reason := b.Reason(key, at); reason != "" {
			w.Evidence[i].Freshness = reason
		}
	}
}

func (w *WorkflowResult) downgradeReview() {
	if w.Review != nil && w.Coverage != "complete" && slices.Contains([]string{"ready", "pass", "ok", "observed"}, w.Review.Verdict) {
		w.Review.Verdict = "unknown"
		if w.Review.CurrentCode != "" {
			w.Review.CurrentCode = "unknown"
		}
	}
}

// An explicitly requested second batch must prove the same authorized
// membership and references. A one-switch refresh never repairs a whole site.
func (w *WorkflowResult) sameSelection(ctx context.Context, db *sql.DB, r *reader, q WorkflowRequest) (bool, error) {
	before := q.Previous
	old := reader{path: r.path, caller: r.caller, action: r.action, page: emptyPage(before), q: InsightRequest{Collection: before, Environment: r.q.Environment, Region: q.Region, VRF: q.VRF, VNI: q.VNI, VLAN: q.VLAN}}
	if err := old.selectMembers(ctx, db); err != nil {
		if errors.Is(err, errNotIndexed) || errors.Is(err, environment.ErrReplayUnavailable) {
			return false, nil
		}
		return false, err
	}
	prior := WorkflowResult{Task: q.Task, Scope: WorkflowScope{Region: q.Region}}
	if err := prior.resolveInputs(ctx, db, &old, q); err != nil {
		if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, op.ErrArguments) {
			return false, nil
		}
		return false, err
	}
	// A previously unseen raw operand has no historical state to compare.
	// A newly complete result is still valid if the authorized roster and
	// references agree. Never apply this exception to an ambiguous object.
	if prior.Choose != "" || prior.GapCount > 0 {
		ok, err := prior.scopeMissingPath(ctx, db, &old, q)
		if err != nil || !ok {
			return false, err
		}
	}
	if prior.Scope.Region != "" && prior.Scope.Region != w.Scope.Region {
		return false, nil
	}
	if prior.Scope.Source != w.Scope.Source || prior.Scope.Target != w.Scope.Target {
		missingSource := prior.Scope.Source == "" && q.Source != "" && prior.Scope.Target == w.Scope.Target
		missingTarget := prior.Scope.Target == "" && q.Target != "" && prior.Scope.Source == w.Scope.Source
		if !missingSource && !missingTarget {
			return false, nil
		}
		w.Verification.ComparisonReason = "previous_incomplete"
	}
	if !slices.Equal(r.keys, old.keys) || old.policy != r.policy {
		return false, nil
	}
	if _, err := old.references(ctx, db); err != nil {
		return false, err
	}
	current := *r
	current.page = emptyPage(r.q.Collection)
	if _, err := current.references(ctx, db); err != nil {
		return false, err
	}
	return slices.Equal(current.page.References, old.page.References), nil
}

func (w *WorkflowResult) followUps(r *reader, q WorkflowRequest) error {
	actions := []NextAction{}
	add := func(name, reason string, args obj) {
		if !r.caller.Managed {
			args["environment"] = q.Environment
		}
		actions = append(actions, NextAction{Operation: "fabric." + name, Arguments: args, Reason: reason, Permissions: []string{"read"}})
	}
	if w.AccessCursor != "" {
		add("workflow", "next_access", obj{"context_ref": w.ContextRef, "access_cursor": w.AccessCursor})
	}
	if w.NextCursor != "" {
		add("workflow", "next_page", obj{"context_ref": w.ContextRef, "cursor": w.NextCursor})
	}
	w.RefreshTargets = len(r.refreshGaps)
	if w.RefreshTargets > 0 && !slices.ContainsFunc(r.keys, func(k string) bool { return q.boundaries.Reason(k, time.Time{}) == "change_pending" }) {
		add("workflow.refresh.preview", "review_task_refresh", obj{"context_ref": w.ContextRef})
	}
	// Sign the separate preview list against its actual authorized membership.
	// A time boundary, edited scope or newly expired probe invalidates the list.
	rr := *r
	rr.q.Cursor = ""
	grouped, err := json.Marshal(r.refreshGaps)
	if err != nil {
		return err
	}
	rr.operation += ".refresh." + rr.token("probes", string(grouped))
	rr.q.Cursor = q.RefreshCursor
	offset, err := rr.position()
	if err != nil || offset > int64(w.RefreshTargets) {
		return op.ErrArguments
	}
	end := min(int(offset)+8, w.RefreshTargets)
	if end < w.RefreshTargets {
		w.RefreshCursor = rr.cursor(int64(end))
		add("workflow", "next_refresh_targets", obj{"context_ref": w.ContextRef, "refresh_cursor": w.RefreshCursor})
	}
	for _, id := range slices.Sorted(maps.Keys(r.refreshGaps))[offset:end] {
		add("collect.preview", "review_before_collect", obj{"collection_id": q.Collection, "subject_id": id, "dimension": r.refreshGaps[id]})
	}
	for _, a := range w.Actions {
		if a.Operation != "fabric.collect.preview" && a.Operation != "fabric.evidence.gaps" && len(actions) < 12 {
			actions = append(actions, a)
		}
	}
	w.Actions = actions
	return nil
}

// A missing raw endpoint is not a candidate. Bound the investigation to an
// explicit region or to the other, uniquely confirmed endpoint. Never expand
// to every visible region merely because one operand could not be found.
func (w *WorkflowResult) scopeMissingPath(ctx context.Context, db *sql.DB, r *reader, q WorkflowRequest) (bool, error) {
	if q.Task != "path" || len(w.Candidates) != 0 || w.Choose == "" {
		return false, nil
	}
	site := w.Scope.Region
	if w.Choose == "source" {
		if q.Source == "" {
			return false, nil
		}
		other, err := workflowLookup(q.Target, false, r.caller)
		if err != nil {
			return false, err
		}
		matches, err := r.workflowByOperand(ctx, db, &other, false, q.TargetID)
		if err != nil {
			return false, err
		}
		if len(matches) > 1 {
			return false, nil
		}
		if len(matches) == 1 {
			site = matches[0].Scope.Region
			w.Scope.Target = matches[0].ID
		}
	} else if q.Target == "" {
		return false, nil
	}
	if site == "" || q.Region != "" && q.Region != site {
		return false, nil
	}
	r.q.Region, w.Scope.Region = site, site
	if err := r.authorize(ctx, db); err != nil {
		return false, err
	}
	w.Scope.Devices = len(r.keys)
	return true, nil
}

func (w *WorkflowResult) unconfirmedPath(ctx context.Context, db *sql.DB, r *reader, q WorkflowRequest) error {
	ok, err := w.scopeMissingPath(ctx, db, r, q)
	if err != nil {
		return err
	}
	if q.membership != "" && q.membership != r.membership() {
		return errWorkflowScope
	}
	if !ok {
		return nil
	}
	raw, err := json.Marshal(q.withoutPages())
	if err != nil {
		return err
	}
	r.operation += "." + r.token("request", string(raw))
	r.refreshGaps = make(map[string][]string)
	if err := w.checkEvidence(ctx, db, r, &q); err != nil {
		return err
	}
	if len(r.refreshGaps) == 0 {
		return nil
	}
	if err := w.issueReference(r, q); err != nil {
		return err
	}
	return w.followUps(r, q)
}
