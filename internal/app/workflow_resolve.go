package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"strings"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func workflowLookup(value string, sw bool, caller op.Caller) (InsightRequest, error) {
	var s InsightRequest
	if value == "" {
		return s, nil
	}
	if _, err := netip.ParseAddr(value); err == nil {
		s.IP = value
	} else if sw {
		s.Name = value
	} else {
		s.MAC = value
	}
	err := normalizeSelection("object.resolve", &s, caller)
	return s, err
}

func (q *WorkflowRequest) authorizeInputs(caller op.Caller) error {
	if _, err := workflowLookup(q.Source, false, caller); err != nil {
		return err
	}
	_, err := workflowLookup(q.Target, q.Task == "impact", caller)
	return err
}

func (w *WorkflowResult) resolveInputs(ctx context.Context, db *sql.DB, r *reader, q WorkflowRequest) error {
	if q.Task != "locate" && q.Task != "path" && q.Task != "impact" {
		return nil
	}
	if q.Task == "path" {
		if err := w.resolve(ctx, db, r, "source", q.Source, q.SourceID); err != nil || w.Choose != "" {
			return err
		}
	}
	if err := w.resolve(ctx, db, r, "target", q.Target, q.TargetID); err != nil || w.Choose != "" {
		return err
	}
	if q.Task == "path" && r.q.Source == r.q.Target {
		return op.ErrArguments
	}
	return nil
}

func (w *WorkflowResult) resolve(ctx context.Context, db *sql.DB, r *reader, side, value, id string) error {
	sw := w.Task == "impact"
	lookup, err := workflowLookup(value, sw, r.caller)
	if err != nil {
		return err
	}
	found, err := r.workflowByOperand(ctx, db, &lookup, sw, id)
	if err != nil {
		return err
	}
	if len(found) != 1 {
		if len(found) == 0 && w.Task == "locate" {
			// The raw endpoint task can still return a scoped absence or missing probes.
			r.q.IP, r.q.MAC = lookup.IP, lookup.MAC
			return nil
		}
		w.Choose = side
		w.MoreCandidates = len(found) > 12
		w.Candidates = append(w.Candidates, found[:min(len(found), 12)]...)
		if len(found) == 0 {
			w.block("object_unconfirmed")
		} else {
			w.block("ambiguous_object")
		}
		return nil
	}
	selected := found[0]
	if side == "source" {
		w.Scope.Source, r.q.Source = selected.ID, selected.ID
		w.Scope.Region = selected.Scope.Region
		return nil
	}
	w.Scope.Target = selected.ID
	switch w.Task {
	case "path":
		r.q.Target = selected.ID
		if selected.Scope.Region == "" || selected.Scope.Region != w.Scope.Region {
			w.Scope.Region = ""
			w.block("cross_region_path_unverified")
			return nil
		}
	case "impact":
		if selected.Scope.Region == "" && len(r.keys) > 1 {
			w.block("complete_region_required")
			return nil
		}
		r.q.Subject = selected.ID
	case "locate":
		r.q.IP, r.q.MAC = lookup.IP, lookup.MAC
		sc := selected.Scope
		r.q.VRF, r.q.VNI = sc.VRF, sc.VNI
		if sc.VNI == 0 {
			r.q.VLAN = sc.VLAN
		}
		w.Scope.VRF, w.Scope.VNI, w.Scope.VLAN = r.q.VRF, r.q.VNI, r.q.VLAN
	}
	// Resolve against the whole authorized roster first. A unique object
	// constrains both the analysis and the proposed probes to its own site.
	if site := selected.Scope.Region; site != "" && r.q.Region == "" {
		r.q.Region, w.Scope.Region = site, site
		if err := r.authorize(ctx, db); err != nil {
			return err
		}
		w.Scope.Devices = len(r.keys)
	}
	return nil
}

// A remote learning entry and a local attachment in the same forwarding
// domain are two witnesses, not two choices. Never collapse distinct sites.
func (r *reader) workflowMatches(ctx context.Context, db *sql.DB, lookup InsightRequest, sw bool) ([]ObjectRef, error) {
	var out []ObjectRef
	if sw {
		var err error
		out, err = r.matchInventory(ctx, db, lookup)
		if err != nil {
			return nil, err
		}
		if lookup.Name == "" || len(out) > 12 {
			return out, nil
		}
	}
	kind, val := "ip_binding", lookup.IP
	if lookup.MAC != "" {
		kind, val = "endpoint", lookup.MAC
	}
	const base = "SELECT " + objectColumns + ` FROM fabric_objects o WHERE o.collection_id=?1
 AND (?2 IS NULL OR o.device_key IN (SELECT value FROM json_each(?2))) AND o.kind=?4
 AND (?5='' OR o.vrf=?5) AND (?6=0 OR o.vlan=?6) AND (?7=0 OR o.vni=?7) `
	statement := base + ` AND o.detail=?3 ORDER BY o.seq`
	if sw {
		kind = "switch"
		value, _ := json.Marshal(lookup.Name)
		val = string(value)
		statement = base + ` AND EXISTS(SELECT 1 FROM fabric_facts f WHERE f.collection_id=o.collection_id AND f.subject=o.subject AND f.attribute='hostname' AND f.permission='hostname' AND f.value=?3 COLLATE NOCASE) ORDER BY o.seq`
	}
	rows, err := db.QueryContext(ctx, statement, r.q.Collection, r.selection(), val, kind, r.q.VRF, r.q.VLAN, r.q.VNI)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[Scope]bool{}
	devices := map[string]bool{}
	for _, o := range out {
		devices[o.ID] = true
	}
	for rows.Next() {
		var row objectRow
		if err := rows.Scan(row.scan()...); err != nil {
			return nil, err
		}
		ref := r.publish(row)
		if sw {
			if devices[ref.ID] {
				continue
			}
			ref.Name = lookup.Name
		} else {
			scope := row.scope
			if scope.VNI != 0 {
				scope.VLAN = 0
			}
			if seen[scope] {
				continue
			}
			seen[scope] = true
		}
		out = append(out, ref)
		if len(out) > 12 {
			break
		}
	}
	return out, rows.Err()
}

func (r *reader) workflowByOperand(ctx context.Context, db *sql.DB, lookup *InsightRequest, sw bool, id string) ([]ObjectRef, error) {
	if id == "" {
		return r.workflowMatches(ctx, db, *lookup, sw)
	}
	if sw {
		key, err := r.deviceKey(id)
		if err != nil || r.deviceID(key) != id {
			return nil, environment.ErrReplayUnavailable
		}
		members, err := r.workflowInventory(ctx, db)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if m.key == key && (r.q.Region == "" || r.q.Region == m.device.Site) {
				return []ObjectRef{{ID: id, Kind: "switch", Scope: Scope{Device: id, Region: m.device.Site}}}, nil
			}
		}
		return nil, environment.ErrReplayUnavailable
	}
	row, err := r.endpointObject(ctx, db, id)
	if err != nil {
		return nil, err
	}
	if r.q.Region != "" && row.scope.Region != r.q.Region || r.q.VLAN != 0 && row.scope.VLAN != r.q.VLAN || r.q.VNI != 0 && row.scope.VNI != r.q.VNI || r.q.VRF != "" && row.scope.VRF != r.q.VRF {
		return nil, op.ErrArguments
	}
	// No clear-text operand or new grant is manufactured. The projected
	// endpoint rows still obey the caller's original field mask.
	if row.kind == "ip_binding" {
		lookup.IP = row.detail
	} else {
		lookup.MAC = row.detail
	}
	return []ObjectRef{r.publish(row)}, nil
}

// The local keys-only read still needs the pinned inventory to recover the
// selected switch's site. Both lookup forms restrict matches to r.keys.
func (r *reader) workflowInventory(ctx context.Context, db *sql.DB) ([]indexedMember, error) {
	if r.members != nil {
		return r.members, nil
	}
	return r.inventory(ctx, db)
}

func (r *reader) matchInventory(ctx context.Context, db *sql.DB, lookup InsightRequest) ([]ObjectRef, error) {
	var out []ObjectRef
	// Inventory includes the management address even if the configuration
	// failed. Restrict the candidate set before inspecting any device fields.
	members, err := r.workflowInventory(ctx, db)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, key := range r.keys {
		allowed[key] = true
	}
	for _, m := range members {
		if !allowed[m.key] {
			continue
		}
		d := m.device
		if lookup.IP != "" && d.Mgmt.String() != lookup.IP || lookup.Name != "" && !strings.EqualFold(d.Name, lookup.Name) && !strings.EqualFold(d.ID, lookup.Name) {
			continue
		}
		id := r.deviceID(m.key)
		ref := ObjectRef{ID: id, Kind: "switch", Scope: Scope{Device: id, Region: d.Site}}
		if r.caller.Fields["hostname"] {
			ref.Name = d.Name
		}
		out = append(out, ref)
	}
	return out, nil
}
