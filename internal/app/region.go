package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/reach"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// An authorized subset cannot prove a region. Match the pinned intent roster
// to the independently authorized inventory before reading any peer bodies.
func (r *reader) loadRegion(ctx context.Context, db *sql.DB, region *fabric.Region) ([]*device.Switch, []string, error) {
	members := r.members
	if members == nil {
		var err error
		members, err = r.inventory(ctx, db)
		if err != nil {
			return nil, nil, err
		}
	}
	allowed := make(map[string]bool, len(r.keys))
	for _, key := range r.keys {
		allowed[key] = true
	}
	keys := make([]string, 0, len(region.Switches))
	for _, m := range members {
		if m.device.Site != region.Name {
			continue
		}
		if !allowed[m.key] {
			r.gap(Gap{Code: "complete_region_required"})
			return nil, nil, nil
		}
		keys = append(keys, m.key)
	}
	if len(keys) == 0 || len(keys) != len(region.Switches) {
		r.gap(Gap{Code: "complete_region_required"})
		return nil, nil, nil
	}
	declared := make(map[string]*fabric.Switch, len(keys))
	for _, s := range region.Switches {
		declared[s.Mgmt.String()] = s
	}
	switches := make([]*device.Switch, 0, len(keys))
	for _, key := range keys {
		sw, err := r.reviewedSwitch(ctx, db, key)
		if err != nil || sw == nil {
			return nil, nil, err
		}
		expected := declared[sw.Key()]
		if !matchesSwitch(sw, expected) {
			r.gap(Gap{Code: "intent_identity_conflict"})
			return nil, nil, nil
		}
		sw.Name = expected.Name
		delete(declared, sw.Key())
		switches = append(switches, sw)
	}
	return switches, keys, nil
}

// For regression rules both the roster and the selected command clocks must
// agree with the requested direction. Never select a previous batch by date.
func (r *reader) previousRegion(ctx context.Context, db *sql.DB, region *fabric.Region, keys []string) (map[string]*device.Switch, error) {
	if r.q.Previous == r.q.Collection {
		return nil, op.ErrArguments
	}
	prev := *r
	prev.runtimeWindow = fleet.RuntimeWindow{}
	prev.q.Collection = r.q.Previous
	prev.page = emptyPage(r.q.Previous)
	prev.page.Review = &ReviewSummary{}
	if err := prev.selectMembers(ctx, db); err != nil {
		return nil, err
	}
	docs, err := prev.references(ctx, db)
	if err != nil {
		return nil, err
	}
	if docs.intent == nil || !slices.Equal(prev.page.References, r.page.References) {
		r.gap(Gap{Code: "reference_changed"})
		return nil, errReviewGap
	}
	old, oldKeys, err := prev.loadRegion(ctx, db, region)
	if errors.Is(err, errReviewGap) {
		r.gap(Gap{Code: "previous_region_unverified"})
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if prev.runtimeWindow.Skewed() {
		r.gap(Gap{Code: "previous_runtime_clock_skew"})
		return nil, errReviewGap
	}
	if !slices.Equal(keys, oldKeys) {
		r.gap(Gap{Code: "region_members_changed"})
		return nil, errReviewGap
	}
	ordered, err := r.regressionClocks(ctx, db, keys)
	if err != nil {
		return nil, err
	}
	if !ordered {
		r.gap(Gap{Code: "regression_evidence_incomparable"})
		return nil, errReviewGap
	}
	result := make(map[string]*device.Switch, len(old))
	for _, sw := range old {
		result[sw.Key()] = sw
	}
	return result, nil
}

func (r *reader) endpointObject(ctx context.Context, db *sql.DB, id string) (objectRow, error) {
	key, err := r.deviceKey(id)
	if err != nil {
		return objectRow{}, err
	}
	rows, err := db.QueryContext(ctx, "SELECT "+objectColumns+" FROM fabric_objects o WHERE collection_id=? AND device_key=? AND kind IN ('endpoint','ip_binding')", r.q.Collection, key)
	if err != nil {
		return objectRow{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var obj objectRow
		if err := rows.Scan(obj.scan()...); err != nil {
			return objectRow{}, err
		}
		if r.objectID(key, obj.subject) == id {
			return obj, nil
		}
	}
	if err := rows.Err(); err != nil {
		return objectRow{}, err
	}
	return objectRow{}, environment.ErrReplayUnavailable
}

func (o *objectRow) endpointScope() endpoint.Scope {
	return endpoint.Scope{Region: o.scope.Region, VRF: o.scope.VRF, VLAN: fabric.VLAN(o.scope.VLAN), VNI: fabric.VNI(o.scope.VNI)}
}

func (r *reader) trace(f *fleet.Fleet, src, dst objectRow) ([]ReviewStep, error) {
	t, err := assure.PathFabric(f).TraceIn(src.detail, dst.detail, src.endpointScope(), dst.endpointScope())
	if err != nil {
		code := "endpoint_unverified"
		if errors.Is(err, reach.ErrAmbiguous) {
			code = "ambiguous_object"
		}
		r.gap(Gap{Code: code})
		return nil, nil
	}
	r.page.Review.Mode = t.ModeCode
	r.page.Review.Verdict = t.VerdictCode
	steps := make([]ReviewStep, 0, len(t.Hops))
	for _, hop := range t.Hops {
		// Omit the free-form hop label, which can contain device and IP data.
		layer, _, _ := strings.Cut(hop.Step, " ")
		switch layer {
		case "分支", "冗余降级", "全部分支异常", "分支待核", "冗余正常", "接入", "网关", "L2VNI", "L3VNI", "本机转发", "EVPN", "NVE", "底层", "MTU", "转发模式", "VRF":
		default:
			layer = "hop"
		}
		steps = append(steps, ReviewStep{Item: layer, Status: hop.Verdict.Code(), Reason: hop.Direction})
	}
	return steps, nil
}

// Compare timestamps as instants. RFC3339Nano omits trailing zeroes and
// therefore does not sort lexically for observations in the same second.
func (r *reader) regressionClocks(ctx context.Context, db *sql.DB, keys []string) (bool, error) {
	selected, err := json.Marshal(keys)
	if err != nil {
		return false, err
	}
	rows, err := db.QueryContext(ctx, `SELECT a.quality, b.quality, a.observed_at, b.observed_at
 FROM fabric_evidence_refs a JOIN fabric_evidence_refs b USING(device_key,dimension)
 WHERE a.collection_id=? AND b.collection_id=? AND a.device_key IN(SELECT value FROM json_each(?))
 AND a.dimension IN ('nve_peers','bgp_evpn','ospf')`, r.q.Previous, r.q.Collection, string(selected))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var a, b, first, second string
		if err := rows.Scan(&a, &b, &first, &second); err != nil {
			return false, err
		}
		if a != b || (a != "complete" && a != "not_applicable") {
			return false, nil
		}
		if a == "complete" {
			before, e1 := time.Parse(time.RFC3339Nano, first)
			after, e2 := time.Parse(time.RFC3339Nano, second)
			if e1 != nil || e2 != nil || !after.After(before) {
				return false, nil
			}
		}
		seen++
	}
	return seen == 3*len(keys), rows.Err()
}
