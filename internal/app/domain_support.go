package app

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/store/environment"
)

// domainSupport preserves uncertainty before scope filters can discard an
// unbound endpoint. Only authorized devices and the requested batch contribute.
func (r *reader) domainSupport(ctx context.Context, db *sql.DB) error {
	if err := r.domainGaps(ctx, db); err != nil {
		return err
	}
	byDevice := map[string][]string{}
	for i := range r.page.Relations {
		edge := &r.page.Relations[i]
		if edge.From.Kind != "endpoint" && edge.From.Kind != "evpn_route" && edge.From.Kind != "ip_binding" {
			continue
		}
		sc := edge.From.Scope
		if sc.VRF == "" && sc.VNI == 0 {
			continue
		}
		ids, seen := byDevice[sc.Device]
		if !seen {
			key, err := r.deviceKey(sc.Device)
			if err != nil {
				return err
			}
			for _, dim := range []string{"configuration", "nve_vnis"} {
				ref, err := r.domainProof(ctx, db, key, dim)
				if err != nil {
					return err
				}
				if ref.ID != "" {
					ids = append(ids, ref.ID)
				}
			}
			byDevice[sc.Device] = ids
		}
		edge.Source = "derived"
		for _, id := range ids {
			if !slices.Contains(edge.EvidenceIDs, id) {
				edge.EvidenceIDs = append(edge.EvidenceIDs, id)
			}
		}
	}
	return nil
}

func (r *reader) domainProof(ctx context.Context, db *sql.DB, key, dim string) (EvidenceRef, error) {
	ref := EvidenceRef{Dimension: dim, Collection: r.q.Collection}
	var raw string
	err := db.QueryRowContext(ctx, `SELECT coalesce(observation_id,''),observed_at,quality,identity FROM fabric_evidence_refs WHERE collection_id=? AND device_key=? AND dimension=?`, r.q.Collection, key, dim).Scan(&raw, &ref.ObservedAt, &ref.Quality, &ref.Identity)
	if err != nil {
		return ref, err
	}
	if ids := r.attach(key, raw, ref); len(ids) > 0 {
		ref.ID = ids[0]
	}
	return ref, nil
}

// A runtime and configuration disagreement may match either VNI. Do not
// turn an unbound row into a positive assertion that a scoped query is empty.
func (r *reader) domainGaps(ctx context.Context, db *sql.DB) error {
	q := r.q
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT o.device_key FROM fabric_evaluations f
 JOIN fabric_objects o USING(collection_id,subject)
 WHERE f.evaluation_id=?1 AND f.rule='segment_mapping_conflict' AND f.status!='pass'
 AND (?2 IS NULL OR o.device_key IN (SELECT value FROM json_each(?2)))
 AND (?3=0 OR o.vlan=?3) AND (?4='' OR o.vrf='' OR o.vrf=?4)
 AND (?5=0 OR o.vni=?5 OR EXISTS (SELECT 1 FROM fabric_objects v WHERE v.collection_id=o.collection_id
   AND v.device_key=o.device_key AND v.kind='l2_vni' AND v.vlan=o.vlan AND v.vni=?5))
 AND (?6='' OR EXISTS (SELECT 1 FROM fabric_objects s WHERE s.collection_id=o.collection_id
   AND s.subject=?6 AND s.vlan=o.vlan AND s.device_key=o.device_key)) ORDER BY o.device_key LIMIT 8`,
		r.page.Evaluation, r.selection(), q.VLAN, q.VRF, q.VNI, r.subject)
	if err != nil {
		return err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, key := range keys {
		r.gap(Gap{Code: "segment_mapping_conflict", Subject: r.deviceID(key), Reason: "forwarding_domain_unconfirmed"})
		for _, d := range []string{"configuration", "nve_vnis"} {
			if _, err := r.domainProof(ctx, db, key, d); err != nil {
				return err
			}
		}
	}
	if len(keys) > 0 || q.VRF == "" && q.VNI == 0 {
		return nil
	}
	return r.unknownDomain(ctx, db)
}

func (r *reader) unknownDomain(ctx context.Context, db *sql.DB) error {
	kind := "endpoint"
	if r.action == "evpn.route" {
		kind = "evpn_route"
	}
	var key string
	err := db.QueryRowContext(ctx, `SELECT o.device_key FROM fabric_objects o
 WHERE o.collection_id=?1 AND o.kind=?2 AND (?3 IS NULL OR o.device_key IN (SELECT value FROM json_each(?3)))
 AND (?4=0 OR o.vlan=?4) AND (?5='' OR o.vrf='' OR o.vrf=?5)
 AND (?6=0 OR o.vni=0 OR o.vni=?6) AND (?7='' OR o.subject=?7)
 AND ((?5!='' AND o.vrf='') OR (?6!=0 AND o.vni=0))
 AND (?6=0 OR o.vni=?6 OR NOT EXISTS (SELECT 1 FROM fabric_objects v WHERE v.collection_id=o.collection_id
 AND v.device_key=o.device_key AND v.kind='l2_vni' AND v.vni=?6 AND v.vlan!=o.vlan)) LIMIT 1`, r.q.Collection, kind, r.selection(), r.q.VLAN, r.q.VRF, r.q.VNI, r.subject).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	r.gap(Gap{Code: "domain_unknown", Subject: r.deviceID(key), Reason: "incomplete_binding"})
	return nil
}

// previewRuntime distinguishes a renderable configuration increment from
// verified preconditions. A confirmed conflict outranks missing peer evidence.
func (r *reader) previewRuntime(ctx context.Context, ref environment.CollectionRef, switches [2]*device.Switch, p *Preview) error {
	if p.Disposition == "blocked" {
		return nil
	}
	return environment.Read(ctx, r.path, func(db *sql.DB) error {
		var digest string
		if err := db.QueryRowContext(ctx, "SELECT digest FROM collection_hash WHERE collection_id=?", ref.ID).Scan(&digest); err != nil {
			return err
		}
		if digest != r.digest {
			return environment.ErrGenerationChanged
		}
		for i, id := range []string{r.q.Source, r.q.Target} {
			key, err := r.deviceKey(id)
			if err != nil {
				return err
			}
			proof, err := r.domainProof(ctx, db, key, "nve_vnis")
			if err != nil {
				return err
			}
			status := previewBinding(switches[i], fabric.VNI(r.q.VNI), fabric.VLAN(p.VLAN), i == 1 && p.Change == "vlan_vni_add")
			switch {
			case proof.Quality != "complete" || status == "unknown":
				r.gap(Gap{Code: "runtime_unavailable", Subject: id, Dimension: "nve_vnis", Reason: proof.Quality})
				if p.Disposition != "blocked" {
					p.Disposition, p.Reason = "unverified", "runtime_unavailable"
				}
			case status != "":
				p.Disposition, p.Reason = "blocked", status
			}
		}
		return nil
	})
}

func previewBinding(sw *device.Switch, vni fabric.VNI, vlan fabric.VLAN, adding bool) string {
	if !adding {
		var mapping fabric.VLAN
		for id, v := range sw.Config.VLANs {
			if v.VNI == vni {
				if mapping != 0 {
					return "segment_mapping_conflict"
				}
				mapping = id
			}
		}
		if mapping == 0 {
			return "unknown"
		}
		vlan = mapping
	}
	row, state := sw.Memberships().Lookup(vni, vlan, "")
	switch state {
	case device.BindingUnknown:
		return "unknown"
	case device.BindingConflict:
		return "segment_mapping_conflict"
	case device.BindingAbsent:
		if !adding {
			return "vni_not_operational"
		}
	case device.BindingMatched:
		if adding && sw.Config.VLANs[vlan].VNI != vni {
			return "segment_mapping_conflict"
		}
		if row.State != "Up" && row.State != "Down" {
			return "unknown"
		}
		if !row.Up || row.State != "Up" {
			return "vni_down"
		}
	}
	return ""
}
