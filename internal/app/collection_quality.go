package app

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// CollectionQuality summarizes the authorized selection. Recovery refers
// only to a later successful collection, never to a change in network health.
type CollectionQuality struct {
	Previous      string          `json:"previous_collection_id,omitempty"`
	Lineage       string          `json:"lineage,omitempty"`
	Total         int             `json:"total"`
	Interrupted   int             `json:"interrupted"`
	Recovered     int             `json:"recovered"`
	RuntimeSpanMS int64           `json:"runtime_span_ms"`
	RuntimeSkewed bool            `json:"runtime_skewed"`
	Members       []MemberQuality `json:"members"`
}

// MemberQuality keeps failures of optional raw queries separate from core probes.
// Neither command text nor the private inventory key is exposed.
type MemberQuality struct {
	Subject  string              `json:"subject_id"`
	State    string              `json:"state"`
	Failure  string              `json:"failure,omitempty"`
	Core     fleet.CommandCounts `json:"core"`
	Optional fleet.CommandCounts `json:"optional_vrf"`
	Gaps     int                 `json:"dimension_gaps"`
	First    time.Time           `json:"first_observed_at,omitzero"`
	Last     time.Time           `json:"last_observed_at,omitzero"`
}

func (m *MemberQuality) observe(receipt *cache.Receipt, runtime *fleet.RuntimeWindow) {
	m.State = "complete"
	m.Failure = string(receipt.Failure)
	if m.Gaps != 0 || fleet.DegradedReceipt(receipt) || receipt.Identity != cache.IdentityMatched {
		m.State = "incomplete"
	}
	for _, dim := range receipt.Dimensions {
		if dim.Dimension != "commands" {
			continue
		}
		for _, c := range dim.Commands {
			counts := &m.Core
			if slices.Contains(nxos.RawCaptures(), c.Command) {
				counts = &m.Optional
			}
			counts.Attempted++
			if c.Failure != "" || !c.Digest.Valid() || c.ObservedAt.IsZero() || c.Identity != cache.IdentityMatched || !c.Source.Available() || c.Source == cache.SourceFallback {
				counts.Failed++
				m.State = "incomplete"
				continue
			}
			counts.Succeeded++
			at := c.ObservedAt.UTC()
			if m.First.IsZero() || at.Before(m.First) {
				m.First = at
			}
			if at.After(m.Last) {
				m.Last = at
			}
			if counts == &m.Core && c.Command != nxos.RunningConfig {
				runtime.Add(at)
			}
		}
	}
	if m.Core.Succeeded == 0 {
		m.State = "incomplete"
	}
	if fleet.CanRetryCollection(*receipt) {
		m.State = "interrupted"
	}
}

func (r *reader) collectionQuality(ctx context.Context, db *sql.DB) error {
	q := &CollectionQuality{Previous: r.q.Previous}
	r.page.Quality = q
	var before *reader
	if r.action == "retry.review" {
		old := reader{path: r.path, caller: r.caller, action: "collection.quality", q: InsightRequest{Collection: r.q.Previous, Environment: r.q.Environment}}
		if err := old.selectMembers(ctx, db); err != nil {
			return err
		}
		before = &old
		linked, err := retryLineage(ctx, db, r.q.Collection, r.q.Previous)
		if err != nil {
			return err
		}
		q.Lineage = "manual"
		if linked {
			q.Lineage = "verified"
		} else {
			r.gap(Gap{Code: "unverified_retry_lineage"})
		}
		r.digest += "/" + old.cursorScope() + "/" + q.Lineage
	}
	pos, err := r.position()
	if err != nil {
		return err
	}
	members, err := r.qualityMembers(ctx, db, before)
	if err != nil {
		return err
	}
	q.Total = len(members)
	if pos < 0 || pos > int64(q.Total) {
		return op.ErrArguments
	}
	end := min(int(pos)+r.limit, q.Total)
	q.Members = members[pos:end]
	if end < q.Total {
		r.page.NextCursor = r.cursor(int64(end))
	}
	return nil
}

// Only the immutable receipt metadata is needed for the summary. Recheck the
// original command bytes in the same view before confirming a recovery.
func (r *reader) qualityMembers(ctx context.Context, db *sql.DB, before *reader) ([]MemberQuality, error) {
	q := r.page.Quality
	var window fleet.RuntimeWindow
	stats := make([]MemberQuality, 0, len(r.keys))
	query, err := db.PrepareContext(ctx, `SELECT count(*) FROM fabric_evidence_refs
 WHERE collection_id=? AND device_key=? AND quality IN ('missing','partial')`)
	if err != nil {
		return nil, err
	}
	defer query.Close()
	for _, key := range r.keys {
		row := MemberQuality{Subject: r.deviceID(key)}
		if err := query.QueryRowContext(ctx, r.q.Collection, key).Scan(&row.Gaps); err != nil {
			return nil, err
		}
		receipt, err := environment.ReadReceipt(ctx, db, r.q.Collection, key)
		if err != nil {
			return nil, err
		}
		if !receipt.BatchStored {
			return nil, environment.ErrReplayUnavailable
		}
		row.observe(&receipt, &window)
		if row.State == "interrupted" {
			q.Interrupted++
		}
		if before != nil {
			recovered, err := r.retryRecovered(ctx, db, before, key)
			if err != nil {
				return nil, err
			}
			if recovered {
				q.Recovered++
				row.State = "commands_recovered"
			} else {
				row.State = "unconfirmed"
			}
		}
		if row.State != "complete" && row.State != "commands_recovered" || row.Gaps > 0 {
			r.gap(Gap{Code: "collection_incomplete", Subject: row.Subject})
		}
		stats = append(stats, row)
	}
	if before != nil {
		if err := r.missingRetries(ctx, db, before); err != nil {
			return nil, err
		}
	}
	q.RuntimeSpanMS = window.Span().Milliseconds()
	q.RuntimeSkewed = window.Skewed()
	if q.RuntimeSkewed {
		r.gap(Gap{Code: "runtime_skew"})
	}
	return stats, nil
}

func (r *reader) missingRetries(ctx context.Context, db *sql.DB, before *reader) error {
	current := make(map[string]bool, len(r.keys))
	for _, key := range r.keys {
		current[key] = true
	}
	keys, err := interruptedKeys(ctx, db, before.q.Collection)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if current[key] || !slices.Contains(before.keys, key) {
			continue
		}
		receipt, err := environment.ReadReceipt(ctx, db, before.q.Collection, key)
		if err != nil {
			return err
		}
		if fleet.CanRetryCollection(receipt) {
			r.gap(Gap{Code: "missing_retry_member", Subject: before.deviceID(key)})
		}
	}
	return nil
}

func (r *reader) retryRecovered(ctx context.Context, db *sql.DB, before *reader, key string) (bool, error) {
	if !slices.Contains(before.keys, key) {
		return false, nil
	}
	ref := environment.CollectionRef{Environment: r.q.Environment, Module: "fabric", ID: before.q.Collection}
	old, err := environment.PinnedMemberInView(ctx, db, ref, key)
	if err != nil {
		return false, err
	}
	if !fleet.CanRetryCollection(old.Receipt) {
		return false, nil
	}
	ref.ID = r.q.Collection
	next, err := environment.PinnedMemberInView(ctx, db, ref, key)
	if err != nil {
		return false, err
	}
	if allow := op.DeviceAuthorization(ctx); allow != nil && (!allow("fabric", old.Device.Clone()) || !allow("fabric", next.Device.Clone())) {
		return false, op.ErrDenied
	}
	if old.Device.ID != next.Device.ID || old.Device.Mgmt != next.Device.Mgmt || old.Device.Platform != next.Device.Platform || old.Device.Name != next.Device.Name {
		return false, nil
	}
	return newerCommands(old, next) && verifiedResponses(ctx, next), nil
}

// Historical decoder gaps can be corrected only by re-attesting the same
// responses. A successful transport alone cannot prove a usable table.
func verifiedResponses(ctx context.Context, m environment.VerifiedMember) bool {
	sw := rebuildSwitch(ctx, m)
	if !sw.Configured() || !sw.Config.MatchesCollectionIdentity(m.Device.Name, m.Device.Mgmt) {
		return false
	}
	for _, c := range m.Proofs {
		if dim, ok := nxos.Dimension(c.Command); ok {
			if !VerifiedDimension(&m.Member, sw, m.Proofs, dim) {
				return false
			}
		}
	}
	return ctx.Err() == nil
}

func newerCommands(old, next environment.VerifiedMember) bool {
	if fleet.DegradedReceipt(&next.Receipt) || next.Receipt.Source != cache.SourceCollected || next.Receipt.Identity != cache.IdentityMatched {
		return false
	}
	var last time.Time
	for _, c := range old.Proofs {
		if c.ObservedAt.After(last) {
			last = c.ObservedAt
		}
	}
	if last.IsZero() {
		return false
	}
	seen := make(map[string]bool, len(next.Proofs))
	for _, c := range next.Proofs {
		if seen[c.Command] || c.Failure != "" || !c.ObservedAt.After(last) || c.Identity != cache.IdentityMatched || c.Source != cache.SourceCollected || !c.Digest.Valid() || c.CollectionID == "" {
			return false
		}
		seen[c.Command] = true
	}
	for _, c := range old.Proofs {
		if !seen[c.Command] {
			return false
		}
	}
	return true
}

func retryLineage(ctx context.Context, db *sql.DB, id, parent string) (bool, error) {
	var installed bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_collection_scope')").Scan(&installed); err != nil || !installed {
		return false, err
	}
	var job, digest, source, claim string
	var data []byte
	err := db.QueryRowContext(ctx, `SELECT s.plan,s.digest,s.parent,s.job,COALESCE(p.claimed,'') FROM fabric_collection_scope s LEFT JOIN fabric_collection_scope p ON s.parent=p.collection_id WHERE s.collection_id=?`, id).Scan(&data, &digest, &source, &job, &claim)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if scopeDigest(id, data, source, job) != digest || source != "" && (source != parent || job == "" || job != claim) {
		return false, environment.ErrReplayUnavailable
	}
	return source != "", nil
}
