package app

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// FirstHopRequest selects one immutable capture and optional forwarding domain.
type FirstHopRequest struct {
	// Target optionally gathers historical learning clues in the same authorized read.
	Target                            string
	DBPath, CollectionID, Region, VRF string
	VNI, VLAN                         int
	Selector                          nd.Selector
}

// FirstHopRow dates configuration with ObservedAt. Only captured addresses
// populate Address and Prefix. For missing_svi, VRF identifies the reviewed
// network scope and does not imply a configured interface.
type FirstHopRow struct {
	DeviceKey, Region, VRF, Interface          string
	Address, Prefix, Mode                      string
	Status, Reason                             string
	VLAN, VNI                                  int
	ObservedAt                                 time.Time
	SVIStatus, SVIReason, VNIStatus, VNIReason string
	SVIObservedAt, VNIObservedAt               time.Time
}

// FirstHopReport is scoped to the historical inventory and selected devices.
type FirstHopReport struct {
	Learning     []LearningGroup
	MoreLearning bool
	Rows         []FirstHopRow
	Issues       []evidence.CollectionGap
}

// InspectFirstHop also accepts unindexed captures. Reuse the same verified
// roster and pinned reference checks as gateway.inspect, without consulting
// today's inventory, intent or the latest collection.
func InspectFirstHop(ctx context.Context, req FirstHopRequest) (FirstHopReport, error) {
	var report FirstHopReport
	if req.DBPath == "" || req.CollectionID == "" || req.VNI < 0 || req.VNI > int(fabric.MaxVNI) || req.VLAN < 0 || req.VLAN > int(fabric.MaxVLAN) {
		return report, op.ErrArguments
	}
	byMAC, err := req.normalizeTarget()
	if err != nil {
		return report, err
	}
	if caller, ok := op.CallerFrom(ctx); ok {
		if byMAC && !caller.Fields["mac"] {
			return report, op.ErrDenied
		}
		if !caller.Fields["ip"] || caller.Managed && (len(caller.Key) != 32 || op.DeviceAuthorization(ctx) == nil) {
			return report, op.ErrDenied
		}
		ctx = environment.WithPrivateEnvironment(ctx, caller.Environment)
	}
	err = environment.Read(ctx, req.DBPath, func(db *sql.DB) error {
		r := reader{learning: req.Target != "", action: "gateway.inspect", q: InsightRequest{Collection: req.CollectionID},
			devices: map[string]string{}, taskProofs: map[string][]taskProof{}}
		if err := r.firstHopInventory(ctx, db, req); err != nil {
			return err
		}
		docs, err := r.references(ctx, db)
		if err != nil {
			return err
		}
		regions, err := r.taskRoster(ctx, db, docs)
		if err != nil {
			return err
		}
		for _, gap := range r.page.Gaps {
			report.Issues = append(report.Issues, evidence.CollectionGap{Code: gap.Code, DeviceKey: gap.Subject})
		}
		report.addRegions(req, docs, regions, &r)
		return ctx.Err()
	})
	if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, sql.ErrNoRows) {
		return FirstHopReport{Issues: []evidence.CollectionGap{{Code: "private_evidence_unavailable"}}}, nil
	}
	if err != nil {
		return FirstHopReport{}, err
	}
	return report, nil
}

func (q *FirstHopRequest) normalizeTarget() (bool, error) {
	if q.Target == "" {
		return false, nil
	}
	if ip, err := netip.ParseAddr(q.Target); err == nil && ip.Zone() == "" {
		q.Target = ip.Unmap().String()
		return false, nil
	}
	mac, err := fabric.ParseMAC(q.Target)
	if err != nil {
		return false, op.ErrArguments
	}
	q.Target = string(mac)
	return true, nil
}

func (report *FirstHopReport) addRegions(req FirstHopRequest, docs documents, regions map[string]*taskRegion, r *reader) {
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		var intent *fabric.Region
		if docs.intent != nil {
			intent, _ = docs.intent.Region(name)
		}
		g := regions[name]
		report.addFirstHops(req, name, g, intent, r.taskProofs)
		if r.learning {
			if intent != nil && !g.partial && len(intent.Switches) == len(g.switches) {
				g.intent = intent
			}
			report.learn(req, name, g, r.taskProofs)
		}
	}
}

func (r *reader) firstHopInventory(ctx context.Context, db *sql.DB, req FirstHopRequest) error {
	r.page.Review = &ReviewSummary{}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT environment,(SELECT COUNT(*) FROM members WHERE collection_id=?)
 FROM metadata WHERE private=1 AND EXISTS(SELECT 1 FROM collections WHERE module='fabric' AND collection_id=?)`, req.CollectionID, req.CollectionID).Scan(&r.q.Environment, &count); err != nil {
		return err
	}
	members, err := loadInventory(ctx, db, req.CollectionID, count)
	if err != nil {
		return err
	}
	if len(members) != count {
		return environment.ErrReplayUnavailable
	}
	r.members = members
	allow := op.DeviceAuthorization(ctx)
	// A published Fabric identity stores its acquisition region in Site.
	// Keep the original key in this private handoff to the suite.
	for _, m := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		if req.Region != "" && m.device.Site != req.Region || !req.Selector.Match(m.device) || allow != nil && !allow("fabric", m.device.Clone()) {
			continue
		}
		r.keys = append(r.keys, m.key)
		r.devices[m.key] = m.key
	}
	return nil
}

func (report *FirstHopReport) addFirstHops(req FirstHopRequest, name string, g *taskRegion, intent *fabric.Region, proofs map[string][]taskProof) {
	type binding struct{ sw, intf string }
	switches := make(map[string]*device.Switch, len(g.switches))
	for _, sw := range g.switches {
		switches[sw.Name] = sw
	}
	rows := map[binding]*FirstHopRow{}
	var order []binding
	for _, v := range assure.InspectGateways(name, intent, g.switches) {
		key := g.ids[v.Switch]
		if key == "" || v.Interface == "" || v.Item == "l3_vni_state" {
			continue
		}
		cfg := switches[v.Switch].Config
		svi, present := cfg.Interfaces[v.Interface]
		vrf, vni := cmp.Or(svi.VRF, "default"), int(cfg.VLANs[v.VLAN].VNI)
		if !present {
			// A missing SVI is not a binding in the default VRF.
			vrf = v.VRF
		}
		if req.VLAN != 0 && req.VLAN != int(v.VLAN) || req.VNI != 0 && req.VNI != vni || req.VRF != "" && req.VRF != vrf {
			continue
		}
		id := binding{v.Switch, v.Interface}
		row := rows[id]
		if row == nil {
			row = newFirstHop(v, key, vrf, vni, svi, proofs[key])
			rows[id] = row
			order = append(order, id)
		}
		row.addInspection(v)
	}
	for _, id := range order {
		row := *rows[id]
		svi := switches[id.sw].Config.Interfaces[id.intf]
		report.addAddresses(row, svi, req.VLAN != 0 || req.VNI != 0)
	}
}

func (report *FirstHopReport) addAddresses(row FirstHopRow, svi device.Interface, scoped bool) {
	if len(svi.Addresses) == 0 {
		if len(svi.Secondary) == 0 {
			report.Issues = append(report.Issues, evidence.CollectionGap{DeviceKey: row.DeviceKey, Code: "gateway_address_unavailable"})
		}
		// Only a selected network can support a negative result. Without
		// an observed address this row cannot identify a client by prefix.
		if scoped && row.Status == "fail" {
			report.Rows = append(report.Rows, row)
		}
	}
	for _, addr := range svi.Addresses {
		row.Address, row.Prefix = addr.Addr().String(), addr.String()
		report.Rows = append(report.Rows, row)
	}
	// The pinned intent checks the primary address only. Interface and
	// VNI observations pertain to both kinds of address.
	for _, addr := range svi.Secondary {
		row.Address, row.Prefix = addr.Addr().String(), addr.String()
		row.Status, row.Reason = "observed", "unmanaged"
		report.Rows = append(report.Rows, row)
	}
}

func newFirstHop(v assure.Inspection, key, vrf string, vni int, svi device.Interface, proofs []taskProof) *FirstHopRow {
	row := &FirstHopRow{DeviceKey: key, Region: v.Region, Interface: v.Interface, VRF: vrf, VLAN: int(v.VLAN), VNI: vni, Mode: "svi",
		SVIStatus: "unknown", SVIReason: "svi_unavailable", VNIStatus: "unknown", VNIReason: "vni_unavailable"}
	if svi.Anycast {
		row.Mode = "anycast"
	}
	for _, p := range proofs {
		switch p.dim {
		case device.DimConfig:
			row.ObservedAt = p.proof.at
		case device.DimInterfaces:
			row.SVIObservedAt = p.proof.at
		case device.DimNVEVNIs:
			row.VNIObservedAt = p.proof.at
		}
	}
	return row
}

func (row *FirstHopRow) addInspection(v assure.Inspection) {
	switch v.Item {
	case "svi_state":
		if !row.SVIObservedAt.IsZero() {
			row.SVIStatus, row.SVIReason = v.Status, v.Reason
		}
	case "vni_state":
		if !row.VNIObservedAt.IsZero() && int(v.VNI) == row.VNI {
			row.VNIStatus, row.VNIReason = v.Status, v.Reason
		}
	case "secondary":
		// An unmanaged secondary address never validates the configured primary.
	default:
		if row.Status == "" || v.Reason == "missing_svi" || v.Status == "fail" && row.Status != "fail" {
			row.Status, row.Reason = v.Status, v.Reason
		}
	}
}
