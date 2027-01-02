package app

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
)

// These are comparisons of two pinned observations. No replay writes a
// scan or changes the authoritative open-risk timeline.
func reviewNetwork(ctx context.Context, db *sql.DB, q patrol.Query, before, after reader, out *patrol.Report) error {
	runtimeTTL, configTTL, err := patrolTTLs(q)
	if err != nil {
		return err
	}
	current, err := after.networkSnapshot(ctx, db)
	if err != nil {
		return err
	}
	if err = after.patrolFreshness(q, out); err != nil {
		return err
	}
	for _, gap := range after.page.Gaps {
		if !slices.Contains(out.Gaps, gap.Code) {
			out.Gaps = append(out.Gaps, gap.Code)
		}
	}
	var prior networkSnapshot
	if out.Comparable {
		prior, err = before.networkSnapshot(ctx, db)
		if err != nil {
			return err
		}
		if prior.intent != current.intent {
			out.Gaps = append(out.Gaps, "intent_changed")
			prior = networkSnapshot{}
		}
	}
	// Index all checks, but materialize only actionable rows, unknowns,
	// and explicit passes for a previously observed issue.
	selected := map[string]TaskRow{}
	for _, snap := range []networkSnapshot{prior, current} {
		for k, row := range snap.rows {
			if row.Status == "unknown" || problem(row) {
				selected[k] = row
			}
		}
	}
	out.Coverage = map[string]int{"network_checks": len(current.rows)}
	for _, key := range slices.Sorted(maps.Keys(selected)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		prototype := selected[key]
		a, b := prior.lookup(prototype), current.lookup(prototype)
		item := after.networkItem(prototype, a, b, networkWindow{q.Now, runtimeTTL, configTTL})
		if item.Status == "unknown" {
			out.Coverage["network_unknown"]++
			if !slices.Contains(out.Gaps, "network_evidence_incomplete") {
				out.Gaps = append(out.Gaps, "network_evidence_incomplete")
			}
		}
		out.Items = append(out.Items, item)
	}
	return nil
}

type networkWindow struct {
	now                   time.Time
	runtimeTTL, configTTL time.Duration
}

type networkSnapshot struct {
	rows   map[string]TaskRow
	intent string
	reader *reader
}

func (r *reader) networkSnapshot(ctx context.Context, db *sql.DB) (networkSnapshot, error) {
	var err error
	if r.members == nil {
		r.members, err = r.inventory(ctx, db)
		if err != nil {
			return networkSnapshot{}, err
		}
	}
	r.action = "patrol"
	r.page = emptyPage(r.q.Collection)
	rows, err := r.taskRows(ctx, db, nil)
	if err != nil {
		return networkSnapshot{}, err
	}
	snap := networkSnapshot{rows: make(map[string]TaskRow, len(rows)), reader: r}
	for _, ref := range r.page.References {
		if ref.Kind == "intent" {
			snap.intent = ref.Digest
		}
	}
	for _, row := range rows {
		key := row.reviewObject + ":" + row.Item
		if _, exists := snap.rows[key]; exists || row.Reason == "conflicting_rows" {
			row.Status, row.Reason = "unknown", "ambiguous_observation"
		}
		snap.rows[key] = row
	}
	return snap, nil
}

func inspectionObject(key string, v assure.Inspection) string {
	// Scope to the device's historical view. Redacted addresses never
	// collapse two different neighbors into the same transition.
	raw := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s", key, v.Region, v.VRF, v.VLAN, v.VNI, v.Layer, v.Protocol, v.Interface, v.Peer, v.Address)
	return string(evidence.DigestOf([]byte(raw)))
}

func problem(row TaskRow) bool {
	return row.Status == "fail" || row.Reason == "divergent" || row.Reason == "gateway_not_observed"
}

type networkObservation struct {
	row      TaskRow
	at       time.Time
	clocks   map[string]time.Time
	evidence []string
	gap      string
}

func (s networkSnapshot) lookup(prototype TaskRow) networkObservation {
	row, ok := s.rows[prototype.reviewObject+":"+prototype.Item]
	// A managed gateway emits a single positive row only after every
	// declared attribute has matched. Unmanaged observations, placement
	// and operational state have independent semantics.
	if !ok && prototype.Layer == "gateway" && prototype.primaryDimension() == device.DimConfig && prototype.Item != "placement" && s.intent != "" {
		if g := s.rows[prototype.reviewObject+":gateway"]; g.Status == "ok" {
			row, ok = g, true
			row.Item = prototype.Item
		}
	}
	if !ok {
		return networkObservation{gap: "missing_observation"}
	}
	n := networkObservation{row: row, clocks: map[string]time.Time{}}
	if row.Status == "unknown" {
		n.gap = "network_evidence_incomplete"
	}
	dims := row.reviewDimensions()
	for _, owner := range []string{row.Scope.Device, row.remote[0], row.remote[1]} {
		if owner == "" {
			continue
		}
		n.attachProofs(s.reader, owner, dims)
	}
	if row.primaryDimension() != device.DimConfig && s.reader.runtimeWindow.Skewed() {
		n.gap = "runtime_clock_skew"
	}
	return n
}

func (n *networkObservation) attachProofs(r *reader, owner string, dims []evidence.Dimension) {
	for _, dim := range dims {
		key := owner + "." + string(dim)
		for _, p := range r.taskProofs[owner] {
			if p.dim != dim {
				continue
			}
			if _, seen := n.clocks[key]; seen || p.proof.at.IsZero() {
				n.gap = "ambiguous_observation"
			}
			n.clocks[key] = p.proof.at
			id := environment.ObservationID(r.q.Collection, p.key, p.pos)
			n.evidence = append(n.evidence, r.evidenceID(p.key, id))
			if dim == n.row.primaryDimension() && p.proof.at.After(n.at) {
				n.at = p.proof.at
			}
		}
		if _, seen := n.clocks[key]; !seen {
			n.gap = "missing_proof"
		}
	}
}

func (v TaskRow) reviewDimensions() []evidence.Dimension {
	dims := []evidence.Dimension{device.DimConfig}
	if d := v.primaryDimension(); d != device.DimConfig {
		dims = append(dims, d)
	}
	if v.Item == "lldp" || v.Item == "cdp" {
		dims = append(dims, device.DimInterfaces)
	}
	return dims
}

func (n *networkObservation) currentGap(w networkWindow) string {
	if n.gap != "" {
		return n.gap
	}
	stale := false
	for key, at := range n.clocks {
		if at.After(w.now) {
			return "future_evidence"
		}
		ttl := w.runtimeTTL
		if strings.HasSuffix(key, "."+string(device.DimConfig)) {
			ttl = w.configTTL
		}
		if w.now.Sub(at) > ttl {
			stale = true
		}
	}
	if stale {
		return "stale_evidence"
	}
	return ""
}

func (r *reader) networkItem(prototype TaskRow, a, b networkObservation, w networkWindow) patrol.Item {
	row := b.row
	if row.Item == "" {
		row = prototype
	}
	item := r.patrolInspection(row)
	item.Layer = "runtime"
	if row.primaryDimension() == device.DimConfig {
		item.Layer = "configuration"
	}
	item.Verify = []string{"核对同一 Fabric、设备、转发域的两端状态", "复核变更后同一源和目的的端到端记录"}
	item.ObservedAt = b.at
	item.Unobserved = b.at.IsZero() && a.at.IsZero()
	if b.at.IsZero() && !a.at.IsZero() {
		item.ObservedAt = a.at
	}
	item.Evidence = slices.Concat(a.evidence, b.evidence)
	if gap := b.currentGap(w); gap != "" {
		item.Gaps = []string{gap}
		if problem(b.row) {
			return item
		}
		item.Status, item.Impact = "unknown", 0
		item.Summary = row.Item + " 证据不足，需复核"
		return item
	}
	if !problem(b.row) {
		item.Status, item.Impact = "unknown", 0
		item.Summary = row.Item + " 变化待核"
	}
	if a.gap != "" || len(a.clocks) != len(b.clocks) {
		return item
	}
	for key, at := range a.clocks {
		if !b.clocks[key].After(at) {
			return item
		}
	}
	switch {
	case problem(a.row) && problem(b.row):
		item.Change = "persistent"
	case problem(b.row):
		item.Change = "new"
	case problem(a.row) && (b.row.Status == "ok" || b.row.Status == "observed" && b.row.Layer != "gateway"):
		item.Status, item.Change, item.Summary = "pass", "resolved", row.Item+" 后次观测通过，仅代表两批变化"
	}
	return item
}

func (r *reader) reviewRisk(q patrol.Query, f Finding, refs map[string]EvidenceRef, item *patrol.Item) {
	item.Identity = r.reviewKeys[f.Subject.ID]
	item.Layer = "configuration"
	if runtimeRule(f.Rule) {
		item.Layer = "runtime"
	}
	item.Verify = []string{"核对同一转发域和对象的新观测", "核验受影响业务的端到端结果"}
	item.Dimensions = ruleDimensions(f.Rule)
	for _, id := range f.EvidenceIDs {
		ref, ok := refs[id]
		if !ok || ref.Collection != q.After {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, ref.ObservedAt)
		if err != nil || at.After(q.Now) || ref.Quality != "complete" {
			item.Gaps = append(item.Gaps, "invalid_evidence_time")
			continue
		}
		if ref.Freshness == "stale" {
			item.Gaps = append(item.Gaps, "stale_evidence")
		}
		if at.After(item.ObservedAt) {
			item.ObservedAt = at
		}
	}
	if item.ObservedAt.IsZero() {
		item.Unobserved = len(item.Evidence) == 0
		item.Gaps = append(item.Gaps, "missing_proof")
	}
}
