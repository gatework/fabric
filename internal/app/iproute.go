package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

// Point queries share the environment's retention and evidence store, but
// never replace a Fabric-wide runtime observation or enter risk scans.
const routeDefaultTTL = 2 * time.Hour
const routeModule = "fabric-route"
const routeDimension evidence.Dimension = "ipv4_route"

// RouteQuery is a typed lookup, never a command. Empty collection selects
// the latest attempt for each exact device, view, VRF and destination.
type RouteQuery struct {
	point                                            routePoint
	now                                              time.Time
	Environment, Collection, Switch, Region, VRF, IP string
	Allow                                            func(nd.Device) bool
	TTL                                              time.Duration
	Boundaries                                       environment.Boundaries
}

// BindRoutePolicy resolves only the selected environment's reuse window.
// A historical store can outlive its optional local environment file.
func (q *InsightRequest) BindRoutePolicy(ctx context.Context, layout nboot.Env, action string) error {
	if action == "route.receipts" {
		b, err := LoadBoundaries(ctx, layout, q.Environment)
		if err != nil {
			return err
		}
		q.boundaries = b
	}
	if action != "route.lookup" && action != "route.receipts" && action != "evidence.explain" {
		return nil
	}
	p, err := layout.ReadEnvironment(ctx, q.Environment, "")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if p != nil {
		q.runtimeTTL = p.RuntimeTTL
	}
	return nil
}

func (q *InsightRequest) routeTTL() time.Duration {
	if q.runtimeTTL > 0 {
		return q.runtimeTTL
	}
	return routeDefaultTTL
}

// RouteResult includes the original query. The returned prefix is not a
// reusable answer for a different destination, even inside this prefix.
type RouteResult struct {
	Collection string         `json:"collection_id"`
	Region     string         `json:"region,omitempty"`
	Switch     string         `json:"switch"`
	DeviceKey  string         `json:"device_key"`
	ObservedAt time.Time      `json:"observed_at,omitzero"`
	VRF        string         `json:"vrf"`
	IP         string         `json:"ip"`
	Route      device.IPRoute `json:"route"`
	Status     string         `json:"status"`
	Stale      bool           `json:"stale"`
}

// Matches filters both live targets and the authenticated, historical
// identity. A caller's selector never changes the underlying evidence.
func (q *RouteQuery) Matches(d nd.Device) bool {
	return d.Platform == nxos.Platform && (q.Region == "" || d.Site == q.Region) &&
		(q.Switch == "" || d.ID == q.Switch || strings.EqualFold(d.Name, q.Switch) || d.Mgmt.String() == q.Switch) &&
		(q.Allow == nil || q.Allow(d.Clone()))
}

func routeResult(ctx context.Context, id string, m environment.Member, ip, vrf string) RouteResult {
	r := RouteResult{Collection: id, Region: m.Device.Site, Switch: m.Device.Name, DeviceKey: m.Receipt.DeviceKey(),
		VRF: vrf, IP: ip, Status: "incomplete", Route: device.IPRoute{NextHops: []device.IPNextHop{}}}
	if r.Switch == "" {
		r.Switch = m.Device.ID
	}
	c := m.Capture.Outputs
	cmd, err := nxos.IPRouteCommand(ip, vrf)
	if err != nil || len(c) != 2 || c[0].Command != nxos.RunningConfig || c[1].Command != cmd {
		return r
	}
	r.ObservedAt = c[1].RecordedAt.UTC()
	if m.Receipt.Failure != "" || m.Receipt.CloseFailure != "" || m.Receipt.Identity != cache.IdentityMatched ||
		m.Receipt.Source != cache.SourceCollected || c[0].RecordedAt.After(c[1].RecordedAt) ||
		c[1].RecordedAt.Sub(c[0].RecordedAt) > 5*time.Minute {
		return r
	}
	for _, o := range c {
		if !o.OK() || o.Identity != cache.IdentityMatched || o.CollectionID == "" || o.RecordedAt.IsZero() {
			return r
		}
	}
	if nxos.CheckRouteIdentity(ctx, nxos.Text(ctx, c[0]), m.Device.Name, m.Device.Mgmt) != nil {
		return r
	}
	route, err := nxos.ParseIPRoute(nxos.Text(ctx, c[1]), ip, vrf)
	if err != nil {
		return r
	}
	r.Route = route
	switch {
	case !route.Prefix.IsValid():
		r.Status = "not_found"
	case slices.ContainsFunc(route.NextHops, func(h device.IPNextHop) bool { return h.Action == "discard" }):
		r.Status = "discard"
	default:
		r.Status = "matched"
	}
	return r
}

// PublishRoute binds the original outputs, per-command receipts and a
// rebuildable route projection in one transaction, including failed attempts.
func PublishRoute(ctx context.Context, root string, q RouteQuery, d nd.Device, c capture.Capture, started time.Time, opErr, closeErr error) (RouteResult, error) {
	cmd, err := nxos.IPRouteCommand(q.IP, q.VRF)
	if err != nil {
		return RouteResult{}, err
	}
	if root == "" || q.Environment == "" || q.Collection != "" || !q.point.matches(q, d) {
		return RouteResult{}, errors.New("fabric: invalid route collection scope")
	}
	b := environment.NewCollection(routeModule, started)
	b.Finished = time.Now().UTC()
	p := ops.CommandSet{device.DimConfig: {nxos.RunningConfig}, routeDimension: {cmd}}
	receipt := ops.Receipt(d, p, []evidence.Dimension{device.DimConfig, routeDimension}, c, cache.SourceCollected, errors.Join(opErr, closeErr))
	receipt.CloseFailure = failure.Primary(closeErr)
	m, err := environment.AttestedMember(receipt, c)
	if err != nil {
		return RouteResult{}, err
	}
	if len(m.Capture.Outputs) != len(c.Outputs) {
		return RouteResult{}, environment.ErrUnattestedCommand
	}
	for _, out := range c.Outputs {
		if out.RecordedAt.After(b.Finished) {
			return RouteResult{}, errors.New("fabric: future route observation")
		}
	}
	r := routeResult(ctx, b.ID, m, q.IP, q.VRF)
	if q.point.Version != 0 {
		m.Projection, err = json.Marshal(q.point)
		if err != nil {
			return RouteResult{}, err
		}
		r.Region = q.point.Region
	}
	if r.Status == "incomplete" && m.Receipt.Failure == "" {
		m.Receipt.Failure = failure.CodeIncomplete
		m.Receipt.Dimensions[1].Status = evidence.StatusFailed
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return RouteResult{}, err
	}
	m.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
		if _, err := tx.ExecContext(ctx, routeDDL); err != nil {
			return err
		}
		if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_route_points_v1"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO fabric_route_points_v1 VALUES (?,?,?,?,?)", id, r.DeviceKey, q.IP, q.VRF, string(encoded))
		return err
	}
	b.Devices = []environment.Member{m}
	if err := environment.Publish(ctx, root, q.Environment, b); err != nil {
		return RouteResult{}, err
	}
	return r, nil
}

const routeDDL = `CREATE TABLE IF NOT EXISTS fabric_route_points_v1 (
 collection_id TEXT PRIMARY KEY, device_key TEXT NOT NULL, ip TEXT NOT NULL, vrf TEXT NOT NULL, result TEXT NOT NULL,
 FOREIGN KEY(collection_id,device_key) REFERENCES members ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fabric_route_target ON fabric_route_points_v1(ip,vrf,device_key);`

type routeRow struct{ id, key, vrf, result string }

func (q *RouteQuery) candidates(ctx context.Context, db *sql.DB) ([]routeRow, error) {
	var present bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='fabric_route_points_v1')").Scan(&present); err != nil || !present {
		return nil, err
	}
	const sqlText = `SELECT collection_id,device_key,vrf,result FROM (
 SELECT p.*, row_number() OVER (PARTITION BY device_key,vrf ORDER BY finished_at DESC,collection_id DESC) AS seq
 FROM fabric_route_points_v1 p JOIN collections USING(collection_id)
 WHERE module=? AND ip=? AND (?='' OR vrf=?) AND (?='' OR collection_id=?))
 WHERE seq=1 ORDER BY device_key,vrf`
	rows, err := db.QueryContext(ctx, sqlText, routeModule, q.IP, q.VRF, q.VRF, q.Collection, q.Collection)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []routeRow
	for rows.Next() {
		var r routeRow
		if err := rows.Scan(&r.id, &r.key, &r.vrf, &r.result); err != nil {
			return nil, err
		}
		found = append(found, r)
	}
	return found, rows.Err()
}

// LookupRoutes verifies private headers and authorizes each historical device
// before fetching bodies. The index accelerates search, not trust decisions.
func LookupRoutes(ctx context.Context, path string, q RouteQuery) ([]RouteResult, error) {
	vrf := q.VRF
	if vrf == "" {
		vrf = "default"
	}
	if _, err := nxos.IPRouteCommand(q.IP, vrf); err != nil {
		return nil, err
	}
	if q.Environment == "" {
		return nil, errors.New("fabric: missing environment")
	}
	ctx = environment.WithPrivateEnvironment(ctx, q.Environment)
	if q.TTL <= 0 {
		q.TTL = routeDefaultTTL
	}
	now := q.now
	if now.IsZero() {
		now = time.Now()
	}
	found := []RouteResult{}
	err := environment.Read(ctx, path, func(db *sql.DB) error {
		rows, err := q.candidates(ctx, db)
		if err != nil {
			return err
		}
		for _, row := range rows {
			result, visible, err := row.replay(ctx, db, q, now)
			if err != nil {
				return err
			}
			if visible {
				found = append(found, result)
			}
		}
		return ctx.Err()
	})
	if errors.Is(err, fs.ErrNotExist) {
		return []RouteResult{}, nil
	}
	if err != nil {
		return nil, err
	}
	return found, nil
}

func (row routeRow) replay(ctx context.Context, db *sql.DB, q RouteQuery, now time.Time) (RouteResult, bool, error) {
	header, err := environment.ReadReceipt(ctx, db, row.id, row.key)
	if err != nil {
		return RouteResult{}, false, err
	}
	if q.Allow != nil && !q.Allow(header.Device.Clone()) {
		return RouteResult{}, false, nil
	}
	ref := environment.CollectionRef{Environment: q.Environment, Module: routeModule, ID: row.id}
	point, err := readRoutePoint(ctx, db, ref, row.key)
	if err != nil {
		return RouteResult{}, false, err
	}
	match := q
	match.Allow = nil // Already authorized the original inventory identity.
	if !point.matches(match, header.Device) {
		return RouteResult{}, false, nil
	}
	m, err := environment.PinnedMemberInView(ctx, db, ref, row.key)
	if err != nil {
		return RouteResult{}, false, err
	}
	r := routeResult(ctx, row.id, m.Member, q.IP, row.vrf)
	if point.Version != 0 {
		r.Region = point.Region
	}
	b, err := json.Marshal(r)
	if err != nil || string(b) != row.result {
		return RouteResult{}, false, errors.New("fabric: route projection differs from pinned evidence")
	}
	r.Stale = r.ObservedAt.IsZero() || r.ObservedAt.After(now) || now.Sub(r.ObservedAt) > q.TTL
	if q.Collection == "" && q.Boundaries.Check(m.Device, m.Capture) != nil {
		r.Route = device.IPRoute{NextHops: []device.IPNextHop{}}
		r.Status = "incomplete"
	}
	return r, true, nil
}
