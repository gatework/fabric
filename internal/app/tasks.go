package app

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/fleet"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// TaskRow is projected before serialization. No switch, intent or raw
// observation can be embedded in a response, even accidentally.
type TaskRow struct {
	// Private join data is set only for an authorized review, before projection.
	reviewObject string
	remote       [2]string
	Scope        Scope             `json:"scope"`
	Switch       string            `json:"switch,omitempty"`
	Item         string            `json:"item"`
	Status       string            `json:"status"`
	Stale        bool              `json:"stale,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	Layer        string            `json:"layer,omitempty"`
	Protocol     string            `json:"protocol,omitempty"`
	Peer         string            `json:"peer,omitempty"`
	Interface    string            `json:"interface,omitempty"`
	Address      string            `json:"address,omitempty"`
	MAC          string            `json:"mac,omitempty"`
	IP           string            `json:"ip,omitempty"`
	Expected     string            `json:"expected,omitempty"`
	Actual       string            `json:"actual,omitempty"`
	Source       string            `json:"source,omitempty"`
	Prefix       string            `json:"prefix,omitempty"`
	Default      bool              `json:"default,omitempty"`
	NextHop      *device.IPNextHop `json:"next_hop,omitempty"`
}

// IsTask declares which operations expose the extended table result.
func IsTask(action string) bool {
	return isFleetTask(action) || action == "route.lookup"
}

func isFleetTask(action string) bool {
	return action == "endpoint.lookup" || action == "peers.inspect" || action == "gateway.inspect"
}

// The parser can recover usable-looking rows from incomplete output.
// Keep the gap but never let those rows prove a neighbor or an attachment.
func clearUnverified(sw *device.Switch, d evidence.Dimension) {
	switch d {
	case device.DimConfig:
		sw.Config = nil
	case device.DimBGP:
		sw.State.BGP = device.BGPSummary{}
	case device.DimOSPF:
		sw.State.OSPF = nil
	case device.DimLLDP:
		sw.State.LLDP = nil
	case device.DimCDP:
		sw.State.Neighbors = nil
	case device.DimInterfaces:
		sw.State.Interfaces = nil
	case device.DimNVEVNIs:
		sw.State.NVEVNIs = nil
	case device.DimNVEPeers:
		sw.State.NVEPeers = nil
	case device.DimVPC:
		sw.State.VPC = nil
	case device.DimPortChannels:
		sw.State.PortChannels = nil
	case device.DimMACIPs:
		sw.State.MACIPs = nil
	case device.DimMACs:
		sw.State.MACs = nil
	case device.DimL2Routes:
		sw.State.L2Routes = nil
	}
}

type taskRegion struct {
	intent   *fabric.Region
	switches []*device.Switch
	ids      map[string]string
	partial  bool
}

func (r *reader) inspectTask(ctx context.Context, db *sql.DB) error {
	r.page.Evaluation = ""
	r.digest += "/tasks-v2"
	pos, err := r.position()
	if err != nil {
		return err
	}
	var page *inspectionPage
	if r.action == "peers.inspect" || r.action == "gateway.inspect" {
		page = &inspectionPage{start: pos, limit: min(r.limit, taskEvidenceLimit)}
	}
	rows, err := r.taskRows(ctx, db, page)
	if err != nil {
		return err
	}
	if page != nil {
		return page.finish(r)
	}
	return r.taskPage(rows)
}

// taskRows verifies one authorized roster once, even when patrol needs both checks.
func (r *reader) taskRows(ctx context.Context, db *sql.DB, page *inspectionPage) ([]TaskRow, error) {
	docs, err := r.references(ctx, db)
	if err != nil {
		return nil, err
	}
	r.page.Evaluation = ""
	r.page.Review = &ReviewSummary{Source: r.action}
	r.runtimeWindow = fleet.RuntimeWindow{}
	r.taskProofs = make(map[string][]taskProof, len(r.keys))
	if r.subject != "" {
		return nil, op.ErrArguments
	}
	regions, err := r.taskRoster(ctx, db, docs)
	if err != nil {
		return nil, err
	}
	var rows []TaskRow
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		g := regions[name]
		var gatewayIntent *fabric.Region
		if docs.intent != nil {
			v, ok := docs.intent.Region(name)
			gatewayIntent = v
			if ok && len(g.switches) == len(v.Switches) && !g.partial {
				g.intent = v
			} else {
				g.partial = true
			}
		}
		if g.partial {
			r.gap(Gap{Code: "complete_region_required"})
		}
		if len(g.switches) == 0 {
			continue
		}
		if r.action == "endpoint.lookup" {
			rows = r.appendEndpointRows(rows, name, g)
		}
		if r.action == "peers.inspect" || r.action == "patrol" {
			rows = r.appendInspectionRows(page, rows, g, assure.InspectPeers(name, g.intent, g.switches))
		}
		if r.action == "gateway.inspect" || r.action == "patrol" {
			// A verified local switch can prove a placement mismatch even when
			// the complete region is unavailable. Do not infer missing peers.
			rows = r.appendInspectionRows(page, rows, g, assure.InspectGateways(name, gatewayIntent, g.switches))
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if r.runtimeWindow.Skewed() {
		r.gap(Gap{Code: "runtime_clock_skew"})
	}
	return rows, nil
}

// Patrol consumes every selected row including private joins. Interactive
// queries need the same verdict but only project the requested page.
func (r *reader) appendInspectionRows(page *inspectionPage, out []TaskRow, g *taskRegion, items []assure.Inspection) []TaskRow {
	if page == nil {
		out = slices.Grow(out, len(items))
	}
	q := r.q
	for j := range items {
		v := &items[j]
		if g.ids[v.Switch] == "" || q.Layer != "" && q.Layer != v.Layer || q.Protocol != "" && q.Protocol != v.Protocol {
			continue
		}
		if !v.MatchesVRF(q.VRF) || q.VLAN != 0 && q.VLAN != int(v.VLAN) || q.VNI != 0 && q.VNI != int(v.VNI) {
			continue
		}
		if page != nil {
			page.add(r, g, v)
			continue
		}
		out = append(out, r.inspectionRow(g, *v))
	}
	return out
}

func (r *reader) inspectionRow(g *taskRegion, v assure.Inspection) TaskRow {
	f := r.caller.Fields
	row := TaskRow{Scope: Scope{Region: v.Region, Device: g.ids[v.Switch], VRF: v.VRF, VNI: int(v.VNI), VLAN: int(v.VLAN)}, Item: v.Item, Status: v.Status, Reason: v.Reason, Layer: v.Layer, Protocol: v.Protocol, Interface: v.Interface}
	if r.reviewKeys != nil {
		row.reviewObject = inspectionObject(r.reviewKeys[row.Scope.Device], v)
		row.remote = g.authorizedPeers(v.Peer)
	}
	if f["hostname"] {
		row.Switch = v.Switch
	}
	if !g.partial && f["hostname"] && f["ip"] && f["mac"] && f["interface_description"] {
		row.Peer, row.Address, row.Expected, row.Actual = v.Peer, v.Address, v.Expected, v.Actual
	}
	return row
}

func (r *reader) appendEndpointRows(out []TaskRow, name string, g *taskRegion) []TaskRow {
	target, _ := lookupValue(r.q)
	groups := g.endpointGroups(target, name, r.q.VRF, r.q.VLAN, r.q.VNI)
	return r.appendGroups(out, name, g, groups)
}

func (g *taskRegion) endpointGroups(target, name, vrf string, vlan, vni int) endpoint.GroupedResult {
	set := &fleet.Fleet{Switches: g.switches}
	if g.intent != nil {
		set.Intent = &fabric.Intent{Schema: fabric.IntentSchema, Regions: []*fabric.Region{g.intent}}
	}
	return assure.Endpoints(set).LookupGrouped(target, endpoint.Scope{Region: name, VRF: vrf, VLAN: fabric.VLAN(vlan), VNI: fabric.VNI(vni)})
}
func (r *reader) appendGroups(out []TaskRow, name string, g *taskRegion, groups endpoint.GroupedResult) []TaskRow {
	f := r.caller.Fields
	if groups.Status == "incomplete" || slices.ContainsFunc(groups.Coverage, func(v endpoint.RegionCoverage) bool { return v.Complete < v.Total }) {
		r.gap(Gap{Code: "endpoint_coverage_incomplete"})
	}
	for _, group := range groups.Groups {
		out = slices.Grow(out, len(group.Attached)+len(group.Remote))
		for _, locs := range [][]endpoint.Location{group.Attached, group.Remote} {
			for _, l := range locs {
				row := endpointRow(f, name, g, group.Status, l)
				out = append(out, row)
			}
		}
	}
	return out
}

func (r *reader) routeTask(ctx context.Context) error {
	q := r.q
	r.devices = map[string]string{}
	req := RouteQuery{Environment: q.Environment, Collection: q.Collection, Region: q.Region, VRF: q.VRF, IP: q.IP, TTL: q.routeTTL(), now: r.now, Boundaries: q.boundaries}
	if allow := op.DeviceAuthorization(ctx); allow != nil {
		req.Allow = func(d nd.Device) bool { return allow("fabric", d.Clone()) }
	}
	found, err := LookupRoutes(ctx, r.path, req)
	if err != nil {
		return err
	}
	if r.action == "route.receipts" {
		return r.receiptPage(found)
	}
	if len(found) == 0 {
		r.gap(Gap{Code: "route_evidence_unavailable"})
	}
	r.page.Review = &ReviewSummary{Source: r.action, EvidenceCount: 0}
	r.keys = nil
	var rows []TaskRow
	for _, v := range found {
		r.keys = append(r.keys, v.DeviceKey)
		if v.Status != "incomplete" && !v.ObservedAt.IsZero() {
			r.page.Review.EvidenceCount++
			r.attachPoint(v)
		}
		base := TaskRow{Scope: Scope{Device: r.deviceID(v.DeviceKey), Region: v.Region, VRF: v.VRF}, Item: "ipv4_rib", Status: v.Status, Stale: v.Stale, IP: v.IP, Default: v.Route.Default}
		if v.Stale || v.Status == "incomplete" {
			r.gap(Gap{Code: "route_evidence_incomplete", Subject: base.Scope.Device})
		}
		if r.caller.Fields["hostname"] {
			base.Switch = v.Switch
		}
		if v.Route.Prefix.IsValid() {
			base.Prefix = v.Route.Prefix.String()
		}
		if len(v.Route.NextHops) == 0 {
			rows = append(rows, base)
		}
		for _, hop := range v.Route.NextHops {
			row := base
			row.NextHop = &hop
			rows = append(rows, row)
		}
	}
	return r.taskPage(rows)
}

// Compute the verdict across the complete selected evidence, then paginate.
// A second-page conflict must be visible even on the first page.
func (r *reader) taskPage(rows []TaskRow) error {
	s := r.page.Review
	s.Total = len(rows)
	s.Verdict = "observed"
	if len(rows) == 0 {
		s.Verdict = "not_observed"
	}
	scopes := map[Scope]bool{}
	for _, row := range rows {
		if row.Stale {
			continue // Retain the historical observation without asserting a current failure.
		}
		r.tallyTask(row.Status, row.Reason)
		if r.action == "endpoint.lookup" {
			scope := row.Scope
			scope.Device = ""
			if scope.VNI != 0 {
				scope.VLAN = 0
			}
			scopes[scope] = true
		}
	}
	if len(scopes) > 1 {
		r.gap(Gap{Code: "ambiguous_scope", Reason: "narrow_scope"})
	}
	if r.page.GapCount > 0 && (s.Verdict != "fail" || r.action == "endpoint.lookup") {
		s.Verdict = "unknown"
	}
	pos, err := r.position()
	if err != nil || pos > int64(len(rows)) {
		return op.ErrArguments
	}
	end := min(int(pos)+r.limit, len(rows))
	if r.taskProofs != nil {
		end = min(end, int(pos)+taskEvidenceLimit)
	}
	r.page.Rows = slices.Clone(rows[pos:end])
	r.attachTaskProofs()
	if end < len(rows) {
		r.page.NextCursor = r.cursor(int64(end))
	}
	return nil
}

func (r *reader) attachPoint(v RouteResult) {
	r.attach(v.DeviceKey, environment.ObservationID(v.Collection, v.DeviceKey, 1), EvidenceRef{
		Collection: v.Collection, Dimension: string(routeDimension), ObservedAt: v.ObservedAt.UTC().Format(time.RFC3339Nano), Quality: "complete", Identity: "matched",
	})
}

// Point receipts do not live in fabric_batches. Recheck membership, the
// exact observation and the original command in the same database view.
func (r *reader) explainPoint(ctx context.Context, db *sql.DB) error {
	var exists bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_route_points_v1')").Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errNotIndexed
	}
	var key, ip, vrf string
	err := db.QueryRowContext(ctx, "SELECT device_key,ip,vrf FROM fabric_route_points_v1 WHERE collection_id=?", r.q.Collection).Scan(&key, &ip, &vrf)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotIndexed
	}
	if err != nil {
		return err
	}
	r.devices = map[string]string{}
	if r.evidenceID(key, environment.ObservationID(r.q.Collection, key, 1)) != r.q.Evidence {
		return environment.ErrReplayUnavailable
	}
	if allow := op.DeviceAuthorization(ctx); allow != nil {
		header, err := environment.ReadReceipt(ctx, db, r.q.Collection, key)
		if err != nil {
			return err
		}
		if !allow("fabric", header.Device.Clone()) {
			return environment.ErrReplayUnavailable
		}
	}
	ref := environment.CollectionRef{Environment: r.q.Environment, Module: routeModule, ID: r.q.Collection}
	m, err := environment.PinnedMemberInView(ctx, db, ref, key)
	if err != nil {
		return err
	}
	result := routeResult(ctx, r.q.Collection, m.Member, ip, vrf)
	if result.Status == "incomplete" || result.ObservedAt.IsZero() {
		return environment.ErrReplayUnavailable
	}
	r.attachPoint(result)
	return nil
}

func endpointRow(f map[string]bool, name string, g *taskRegion, status string, l endpoint.Location) TaskRow {
	row := TaskRow{Scope: Scope{Device: g.ids[l.Switch], Region: name, VRF: l.VRF, VLAN: int(l.VLAN), VNI: int(l.VNI)}, Item: "remote", Status: status, Interface: l.Port, Source: string(l.Source)}
	if l.PeerLearned {
		row.Item = "peer_learned"
	} else if l.Local {
		row.Item = "local"
	}
	if f["hostname"] {
		row.Switch = l.Switch
	}
	if f["ip"] {
		row.IP = l.IP
		if !g.partial {
			row.Address = l.VTEP
		}
	}
	if f["mac"] {
		row.MAC = string(l.MAC)
	}

	return row
}

// Reserve one reference per displayed row before filling the remaining
// budget with supporting dimensions. Defer signing until after pagination.
const taskEvidenceLimit = 32

type taskProof struct {
	key   string
	dim   evidence.Dimension
	pos   int
	proof proof
}

func (v TaskRow) primaryDimension() evidence.Dimension {
	if v.Source != "" {
		return evidence.Dimension(v.Source)
	}
	switch v.Item {
	case "vni", "vni_state", "l3_vni_state":
		return device.DimNVEVNIs
	case "port", "svi_state":
		return device.DimInterfaces
	case "link_config":
		return device.DimConfig
	}
	switch v.Protocol {
	case "lldp":
		return device.DimLLDP
	case "cdp":
		return device.DimCDP
	case "ospf":
		return device.DimOSPF
	case "bgp":
		return device.DimBGP
	case "nve":
		return device.DimNVEPeers
	case "vpc":
		return device.DimVPC
	}
	return device.DimConfig
}

func (r *reader) attachTaskProofs() {
	if r.taskProofs == nil {
		return
	}
	r.page.Evidence = r.page.Evidence[:0]
	seen := make(map[string]bool, taskEvidenceLimit)
	add := func(p taskProof) {
		raw := environment.ObservationID(r.q.Collection, p.key, p.pos)
		if !seen[raw] {
			seen[raw] = true
			r.attach(p.key, raw, EvidenceRef{Dimension: string(p.dim), Quality: p.proof.quality, Identity: p.proof.identity, ObservedAt: p.proof.at.Format(time.RFC3339Nano)})
		}
	}
	// Negative results also need evidence. Emit only verified dimensions
	// from the authorized selection, in the same deterministic device order.
	if len(r.page.Rows) == 0 {
		for _, key := range r.keys {
			for _, p := range r.taskProofs[r.deviceID(key)] {
				if len(seen) >= taskEvidenceLimit {
					return
				}
				add(p)
			}
		}
		return
	}
	for _, row := range r.page.Rows {
		refs := r.taskProofs[row.Scope.Device]
		if len(refs) == 0 {
			continue
		}
		best := refs[0]
		for _, p := range refs {
			if p.dim == row.primaryDimension() {
				best = p
				break
			}
		}
		add(best)
	}
	for _, row := range r.page.Rows {
		for _, p := range r.taskProofs[row.Scope.Device] {
			if len(seen) >= taskEvidenceLimit {
				return
			}
			add(p)
		}
	}
}

func (g *taskRegion) authorizedPeers(peers string) [2]string {
	var owners [2]string
	if g.intent != nil && peers != "" {
		for n, peer := range strings.Split(peers, ",") {
			if n < len(owners) {
				owners[n] = g.ids[peer]
			}
		}
	}
	return owners
}

// tallyTask always runs before a display filter or a page boundary.
func (r *reader) tallyTask(status, reason string) {
	s := r.page.Review
	if reason == "divergent" || reason == "gateway_not_observed" {
		r.page.Differences++
	}
	switch status {
	case "fail", "conflict", "discard", "not_found":
		s.Verdict = "fail"
	case "unknown", "incomplete", "ambiguous":
		if s.Verdict != "fail" {
			s.Verdict = "unknown"
		}
	}
}
