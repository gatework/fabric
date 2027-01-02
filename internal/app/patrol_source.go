package app

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/bootstrap"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// Patrol reads regular Fabric collections only. An unverified observation
// can show a current finding but can never establish a change or recovery.
func Patrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return readPatrol(ctx, q, false, nil)
}

func readPatrol(ctx context.Context, q patrol.Query, ephemeral bool, labels map[string]string) (patrol.Report, error) {
	caller, ok := op.CallerFrom(ctx)
	allow := op.DeviceAuthorization(ctx)
	if !ok || len(caller.Key) != 32 || caller.Environment != q.Environment || caller.Managed && allow == nil {
		return patrol.Report{}, op.ErrDenied
	}
	if q.Before != "" && (q.After == "" || q.Before == q.After) {
		return patrol.Report{}, op.ErrArguments
	}
	ctx = environment.WithPrivateEnvironment(ctx, q.Environment)
	report := patrol.Report{Module: "fabric", Source: "observation"}
	if q.After == "" {
		id, err := lastPatrolCollection(ctx, q)
		if err != nil || id == "" {
			return noPatrolEvidence(err)
		}
		q.After = id
	} else if q.Scheduled {
		report.Source = "schedule"
	} else {
		report.Source = "pinned"
	}
	if q.Now.IsZero() {
		q.Now = time.Now().UTC()
	}
	err := environment.Read(ctx, q.Path, func(db *sql.DB) error {
		after, err := patrolReader(ctx, db, q, caller, q.After)
		if err != nil {
			return err
		}
		if after.members == nil {
			after.members, err = after.inventory(ctx, db)
			if err != nil {
				return err
			}
		}
		report.After, report.Checked = q.After, len(after.keys)
		if after.page.GapCount > 0 {
			report.Gaps = append(report.Gaps, "collection_incomplete")
		}
		if err := patrolRisks(ctx, db, q, after, &report); err != nil {
			return err
		}
		if after.caller.Fields["hostname"] {
			after.patrolNames(&report, ephemeral, labels)
		}
		return nil
	})
	if err != nil {
		return noPatrolEvidence(err)
	}
	return report, nil
}

func noPatrolEvidence(err error) (patrol.Report, error) {
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotIndexed) || errors.Is(err, environment.ErrReplayUnavailable) {
		return patrol.Report{Module: "fabric", Source: "unavailable", Gaps: []string{"collection_unavailable"}}, nil
	}
	return patrol.Report{}, err
}

func patrolReader(ctx context.Context, db *sql.DB, q patrol.Query, caller op.Caller, collection string) (reader, error) {
	r := reader{path: q.Path, caller: caller, action: "risk.list", operation: "risk.list", page: emptyPage(collection), limit: 100, now: q.Now,
		q: InsightRequest{Environment: q.Environment, Region: q.Region, Collection: collection, Limit: 100}}
	// Patrol and review must identify the same object even when the
	// projected display labels change between callers or invocations.
	r.reviewKeys = make(map[string]string)
	if err := r.selectMembers(ctx, db); err != nil {
		return reader{}, err
	}
	return r, r.coverage(ctx, db)
}

// Reuse the archival transition engine, including per-dimension failure
// clocks, without publishing a scan. Never manufacture a pair from two
// adjacent observations, including partial or ad-hoc acquisitions.
func patrolRisks(ctx context.Context, db *sql.DB, q patrol.Query, after reader, out *patrol.Report) error {
	var before reader
	if q.Before != "" {
		var err error
		before, err = patrolReader(ctx, db, q, after.caller, q.Before)
		switch {
		case errors.Is(err, errNotIndexed), errors.Is(err, environment.ErrReplayUnavailable):
			out.Gaps = append(out.Gaps, "previous_collection_unavailable")
		case err != nil:
			return err
		default:
			out.Before = q.Before
			if before.page.GapCount > 0 {
				out.Gaps = append(out.Gaps, "previous_collection_incomplete")
			}
			if err := patrolPair(ctx, db, before, after, out); err != nil {
				return err
			}
		}
	}
	r := after
	if out.Comparable {
		r.action, r.operation = "risk.compare", "risk.compare"
		r.q.Before, r.q.After = before.page.Evaluation, after.page.Evaluation
	}
	for {
		r.page = emptyPage(q.After)
		r.page.Evaluation = after.page.Evaluation
		var err error
		if out.Comparable {
			err = r.compareMembers(ctx, db, before, after)
		} else {
			err = r.records(ctx, db)
		}
		if err != nil {
			return err
		}
		r.patrolRiskItems(q, out)
		if r.page.NextCursor == "" {
			if q.Review {
				return reviewNetwork(ctx, db, q, before, after, out)
			}
			return patrolNetwork(ctx, db, q, after, out)
		}
		r.q.Cursor = r.page.NextCursor
	}
}

func patrolPair(ctx context.Context, db *sql.DB, before, after reader, out *patrol.Report) error {
	advances, err := batchPairAdvances(ctx, db, out.Before, out.After)
	if err != nil {
		return err
	}
	switch {
	case before.policy == "" || before.policy != after.policy:
		out.Gaps = append(out.Gaps, "policy_changed")
	case !slices.Equal(before.keys, after.keys):
		out.Gaps = append(out.Gaps, "device_scope_changed")
	case !advances:
		out.Gaps = append(out.Gaps, "batch_not_newer")
	default:
		out.Comparable = true
	}
	return nil
}

func patrolRisk(f Finding) patrol.Item {
	item := patrol.Item{Region: f.Subject.Scope.Region, Subject: f.Subject.ID, Rule: f.Rule, Severity: f.Severity, Status: f.Verdict,
		Change: cmp.Or(f.Transition, "incomparable"), Summary: cmp.Or(ruleCatalog[f.Rule].meta.Title, "归档风险待复核"),
		Evidence: f.EvidenceIDs, Next: "fabric.risk.list"}
	if item.Change == "incomparable" && item.Status == "pass" {
		item.Status = "unknown"
	}
	if item.Status == "fail" {
		item.Impact, item.Unit = 1, "对象"
	}
	if item.Change == "resolved" {
		item.Next = "fabric.risk.compare"
	}
	if vni := f.Subject.Scope.VNI; vni != 0 {
		item.Summary += fmt.Sprintf(" · VNI %d", vni)
	}
	return item
}

// Peer and gateway checks are live interpretations of pinned data. They
// must not close risks or imply a historical transition.
func patrolNetwork(ctx context.Context, db *sql.DB, q patrol.Query, r reader, out *patrol.Report) error {
	r.action = "patrol"
	r.page = emptyPage(q.After)
	rows, err := r.taskRows(ctx, db, nil)
	if err != nil {
		return err
	}
	for _, gap := range r.page.Gaps {
		if !slices.Contains(out.Gaps, gap.Code) {
			out.Gaps = append(out.Gaps, gap.Code)
		}
	}
	if err := r.patrolFreshness(q, out); err != nil {
		return err
	}
	for _, row := range rows {
		if row.Status == "unknown" {
			if !slices.Contains(out.Gaps, "network_evidence_incomplete") {
				out.Gaps = append(out.Gaps, "network_evidence_incomplete")
			}
			continue
		}
		if row.Status != "fail" && row.Reason != "divergent" && row.Reason != "gateway_not_observed" {
			continue
		}
		out.Items = append(out.Items, r.patrolInspection(row))
	}
	return nil
}

func (r *reader) patrolInspection(row TaskRow) patrol.Item {
	item := patrol.Item{Region: row.Scope.Region, Subject: row.Scope.Device, Rule: "fabric." + row.Layer + "." + row.Item,
		Status: "fail", Change: "incomparable", Severity: "high", Next: "fabric.peers.inspect", Impact: 1, Unit: "设备"}
	item.Identity = row.reviewObject
	for _, dim := range row.reviewDimensions() {
		item.Dimensions = append(item.Dimensions, string(dim))
	}
	if row.Layer == "gateway" {
		item.Next = "fabric.gateway.inspect"
		item.Summary = "分布式网关"
	} else {
		item.Summary = row.Layer + " " + strings.ToUpper(row.Protocol)
		item.Rule = "fabric." + row.Protocol + "." + row.Item
	}
	if row.Scope.VNI != 0 {
		item.Summary += fmt.Sprintf(" VNI %d", row.Scope.VNI)
	}
	if row.Status == "fail" {
		item.Summary += " 校验异常"
	} else {
		item.Status, item.Severity = "difference", "medium"
		item.Summary += " 观测存在差异"
	}
	for _, ref := range r.taskProofs[row.Scope.Device] {
		if ref.dim == row.primaryDimension() || ref.dim == device.DimConfig {
			id := environment.ObservationID(r.q.Collection, ref.key, ref.pos)
			item.Evidence = append(item.Evidence, r.evidenceID(ref.key, id))
		}
	}
	return item
}

// A temporary CLI identity cannot reproduce signed links in a subsequent
// process. Use only authorized hostnames and avoid issuing unusable IDs.
func (r *reader) patrolNames(out *patrol.Report, ephemeral bool, labels map[string]string) {
	names := make(map[string]string, len(r.keys))
	for _, m := range r.members {
		if _, ok := slices.BinarySearch(r.keys, m.key); !ok {
			continue
		}
		names[r.deviceID(m.key)] = term.SingleLine(m.device.Name)
	}
	for i := range out.Items {
		item := &out.Items[i]
		dev, _, _ := strings.Cut(item.Subject, ".")
		name := cmp.Or(names[dev], "设备待核")
		if ephemeral {
			item.Subject = name
			item.Evidence = nil
		} else if labels != nil {
			labels[item.Subject] = name
		} else {
			item.Summary = name + " · " + item.Summary
		}
	}
	if ephemeral && len(out.Items) > 0 {
		out.Gaps = append(out.Gaps, "identity_key_unavailable")
	}
}

func lastPatrolCollection(ctx context.Context, q patrol.Query) (string, error) {
	allow := op.DeviceAuthorization(ctx)
	ref := environment.CollectionRef{Environment: q.Environment, Module: "fabric"}
	batches, err := environment.ListScopedBatches(ctx, q.Path, ref, 1, func(d nd.Device) bool {
		return (q.Region == "" || d.Site == q.Region) && (allow == nil || allow("fabric", d.Clone()))
	})
	if err != nil || len(batches) == 0 {
		return "", err
	}
	return batches[0].ID, nil

}

func patrolTTLs(q patrol.Query) (time.Duration, time.Duration, error) {
	if q.Profile == nil {
		return bootstrap.DefaultRuntimeTTL, bootstrap.DefaultConfigTTL, nil
	}
	policy, err := q.Profile.ResolveCollection("fabric", 0)
	if err != nil {
		return 0, 0, err
	}
	return policy.RuntimeTTL, policy.ConfigTTL, nil
}

func (r *reader) patrolFreshness(q patrol.Query, out *patrol.Report) error {
	runtimeTTL, configTTL, err := patrolTTLs(q)
	if err != nil {
		return err
	}
	stale := false
	for _, refs := range r.taskProofs {
		for _, ref := range refs {
			t := ref.proof.at
			ttl := runtimeTTL
			if ref.dim == device.DimConfig {
				ttl = configTTL
			}
			if t.IsZero() || t.After(q.Now) || q.Now.Sub(t) > ttl {
				stale = true
			}
			if !t.After(q.Now) && t.After(out.ObservedAt) {
				out.ObservedAt = t
			}
		}
	}
	if out.ObservedAt.IsZero() {
		out.Gaps = append(out.Gaps, "no_observations")
	}
	if stale {
		out.Gaps = append(out.Gaps, "stale_evidence")
	}

	return nil
}

func (r *reader) patrolRiskItems(q patrol.Query, out *patrol.Report) {
	var refs map[string]EvidenceRef
	if q.Review {
		refs = make(map[string]EvidenceRef, len(r.page.Evidence))
		for _, e := range r.page.Evidence {
			refs[e.ID] = e
		}
	}
	for _, f := range r.page.Findings {
		item := patrolRisk(f)
		if q.Review {
			r.reviewRisk(q, f, refs, &item)
		} else {
			item.Identity = r.reviewKeys[f.Subject.ID]
			item.Dimensions = ruleDimensions(f.Rule)
		}
		if item.Status == "unknown" && !slices.Contains(out.Gaps, "risk_evidence_incomplete") {
			out.Gaps = append(out.Gaps, "risk_evidence_incomplete")
		}
		out.Items = append(out.Items, item)
	}
}
