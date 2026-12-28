package app

import (
	"context"
	"database/sql"
	"encoding/json"
)

// gapPage traverses the full authorized set independently of the summary's sample.
func (r *reader) gapPage(ctx context.Context, db *sql.DB) error {
	pos, err := r.position()
	if err != nil {
		return err
	}
	const from = ` FROM fabric_evidence_refs WHERE collection_id=?1 AND quality IN ('partial','missing')
 AND (?2 IS NULL OR device_key IN (SELECT value FROM json_each(?2)))`
	selection := r.selection()
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*)"+from, r.q.Collection, selection).Scan(&count); err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, "SELECT device_key,dimension,quality,reason"+from+" ORDER BY device_key,dimension LIMIT ?3 OFFSET ?4", r.q.Collection, selection, r.limit, pos)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var gap Gap
		if err = rows.Scan(&key, &gap.Dimension, &gap.Reason, &gap.Code); err != nil {
			return err
		}
		gap.Subject = r.deviceID(key)
		if len(r.page.Gaps) < 8 {
			r.gap(gap)
		} else {
			r.page.Gaps = append(r.page.Gaps, gap)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	r.page.GapCount = count
	if count > 0 {
		r.page.Coverage = "partial"
	}
	if end := pos + int64(len(r.page.Gaps)); end < int64(count) {
		r.page.NextCursor = r.cursor(end)
	}
	return nil
}

// Explicit rule membership keeps unrelated configuration findings out of a scenario.
func scenarioRules(s string) string {
	ids := []string{}
	for _, rule := range ArchivedRules() {
		if rule.SubjectKind == "region" {
			continue
		}
		if matchesScenario(s, rule.ID) {
			ids = append(ids, rule.ID)
		}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

func matchesScenario(s, id string) bool {
	switch id {
	case "fabric.vpc_unhealthy", "fabric.vpc_member_unhealthy", "fabric.vpc_member_degraded",
		"fabric.vpc_vtep", "fabric.vpc_options", "fabric.virtual_peer_link_tcam", "fabric.port_channel_member_down":
		return s == "vpc" || s == "maintenance" || s == "connectivity" || s == "endpoint"
	case "fabric.bgp_session_down", "fabric.bgp_no_prefixes", "fabric.nve_peer_down", "fabric.nve_control_plane", "fabric.spine_overlay_residue", "fabric.ospf_not_full":
		return s == "overlay" || s == "connectivity" || s == "maintenance"
	case "fabric.duplicate_mac":
		return s == "endpoint" || s == "overlay" || s == "connectivity"
	case "fabric.nve_vni_down", "fabric.vni_not_operational", "fabric.segment_incomplete", "segment_mapping_conflict", "fabric.vni_layer_conflict", "fabric.svi_attributes", "fabric.orphan_svi", "fabric.empty_vrf":
		return s != "vpc"
	case "fabric.switch_scale":
		return s == "maintenance"
	default:
		return false
	}
}
