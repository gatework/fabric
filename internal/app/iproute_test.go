package app

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

func samplePoint(t *testing.T, ip, vrf string) (RouteQuery, nd.Device, capture.Capture) {
	t.Helper()
	q := RouteQuery{Environment: "lab", IP: ip, VRF: vrf}
	d := nd.Device{ID: "id", Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.15"), Platform: nxos.Platform, Site: "dc1"}
	at := time.Now().UTC().Add(-time.Minute)
	cmd, err := nxos.IPRouteCommand(ip, vrf)
	if err != nil {
		t.Fatal(err)
	}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: nxos.RunningConfig, Raw: "hostname leaf\n", RecordedAt: at, Identity: cache.IdentityMatched, CollectionID: "control"},
		{Command: cmd, Raw: "IP Route Table for VRF \"" + vrf + "\"\n198.51.100.0/24, ubest/mbest: 1/0\n *via 203.0.113.1, Eth1/2, [110/50], 10h, ospf-7", RecordedAt: at.Add(time.Second), Identity: cache.IdentityMatched, CollectionID: "route"},
	}}
	return q, d, c
}

func TestRoutePointScopeAndReplay(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	q, d, c := samplePoint(t, "198.51.100.35", "blue")
	r, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil || r.Status != "matched" {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	pinned := q
	pinned.Collection = r.Collection
	rows, err := LookupRoutes(ctx, path, pinned)
	if err != nil || len(rows) != 1 || rows[0].Route.Prefix.String() != "198.51.100.0/24" || rows[0].Stale {
		t.Fatalf("replay %+v err=%v", rows, err)
	}
	for _, tc := range []struct {
		name   string
		narrow func(*RouteQuery)
	}{
		{"other-IP-inside-prefix", func(q *RouteQuery) { q.IP = "198.51.100.37" }},
		{"wrong-vrf", func(q *RouteQuery) { q.VRF = "red" }},
		{"wrong-device", func(q *RouteQuery) { q.Switch = "border1" }},
		{"wrong-domain", func(q *RouteQuery) { q.Region = "dc2" }},
		{"denied-device", func(q *RouteQuery) { q.Allow = func(nd.Device) bool { return false } }},
		{"foreign-collection", func(q *RouteQuery) { q.Collection = "fabric-other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			query := pinned
			tc.narrow(&query)
			if rows, err := LookupRoutes(t.Context(), path, query); err != nil || len(rows) != 0 {
				t.Fatalf("scope leak: %v %v", rows, err)
			}
		})
	}
	wrong := pinned
	wrong.Environment = "elsewhere"
	if rows, err := LookupRoutes(ctx, path, wrong); err == nil || len(rows) != 0 {
		t.Fatalf("cross-environment lookup: %v %v", rows, err)
	}
	stale := pinned
	stale.TTL = time.Second
	if rows, err := LookupRoutes(ctx, path, stale); err != nil || len(rows) != 1 || !rows[0].Stale {
		t.Fatalf("stale: %+v, %v", rows, err)
	}
	other, _, raw := samplePoint(t, q.IP, "red")
	raw.Outputs[1].Raw = "IP Route Table for VRF \"red\"\nRoute not found"
	if row, err := PublishRoute(ctx, root, other, d, raw, raw.Outputs[0].RecordedAt, nil, nil); err != nil || row.Status != "not_found" {
		t.Fatalf("negative answer: %+v, %v", row, err)
	}
	global := q
	global.VRF = ""
	if rows, err := LookupRoutes(ctx, path, global); err != nil || len(rows) != 2 {
		t.Fatalf("multi-vrf: %+v, %v", rows, err)
	}
	if _, err := PublishRoute(ctx, root, q, d, capture.Capture{}, time.Now().UTC(), failure.New(failure.CodeUnreachable, "route-test"), nil); err != nil {
		t.Fatal(err)
	}
	rows, err = LookupRoutes(ctx, path, q)
	if err != nil || len(rows) != 1 || rows[0].Status != "incomplete" || rows[0].Route.Prefix.IsValid() {
		t.Fatalf("failure cannot reuse old success: %+v, %v", rows, err)
	}
	if rows, err := LookupRoutes(ctx, path, pinned); err != nil || len(rows) != 1 || rows[0].Status != "matched" {
		t.Fatalf("fixed answer moved: %+v, %v", rows, err)
	}
	if batches, err := environment.ListBatches(ctx, path, environment.CollectionRef{Environment: "lab", Module: "fabric"}, 10); err != nil || len(batches) != 0 {
		t.Fatalf("point lookup polluted normal batch list: %v %v", batches, err)
	}
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
}

func TestRoutePointFailures(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		alter func(*capture.Capture) error
	}{
		{"wrong-hostname", func(c *capture.Capture) error { c.Outputs[0].Raw = "hostname other"; return nil }},
		{"route-command-rejected", func(c *capture.Capture) error {
			c.Outputs[1].Failure = failure.CodeRejected
			return failure.New(failure.CodeRejected, "route")
		}},
		{"truncation", func(c *capture.Capture) error { c.Outputs[1].Raw = ""; return nil }},
		{"clock-skew", func(c *capture.Capture) error {
			c.Outputs[0].RecordedAt = c.Outputs[0].RecordedAt.Add(-time.Hour)
			return nil
		}},
		{"missing-route", func(c *capture.Capture) error { c.Outputs = c.Outputs[:1]; return errors.New("interrupted") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			root := t.TempDir()
			path, err := environment.Path(root, "lab")
			if err != nil {
				t.Fatal(err)
			}
			q, d, c := samplePoint(t, "198.51.100.1", "blue")
			opErr := tc.alter(&c)
			r, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, opErr, nil)
			if err != nil || r.Status != "incomplete" {
				t.Fatalf("receipt: %+v, %v", r, err)
			}
			rows, err := LookupRoutes(ctx, path, q)
			if err != nil || len(rows) != 1 || rows[0].Status != "incomplete" {
				t.Fatalf("replay: %+v, %v", rows, err)
			}
		})
	}
}

func TestRouteIndexIntegrity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	q, d, c := samplePoint(t, "198.51.100.1", "blue")
	if _, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil); err != nil {
		t.Fatal(err)
	}
	db, err := environment.OpenDomainWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, "UPDATE fabric_route_points_v1 SET result='{}'")
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	if rows, err := LookupRoutes(ctx, path, q); len(rows) != 0 || err == nil {
		t.Fatal("corrupt projection accepted")
	}
}

func TestPointRouteRotation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	q, d, c := samplePoint(t, "198.51.100.1", "blue")
	first, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"198.51.100.4", "198.51.100.9"} {
		q, d, c := samplePoint(t, ip, "blue")
		if _, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	policy := environment.Retention{Modules: []string{routeModule}, FullDays: 7, DailyDays: 30, ConfigVersions: 3}
	now := time.Now().UTC().AddDate(0, 0, 60)
	preview, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || preview.Candidates == 0 {
		t.Fatalf("preview %+v, %v", preview, err)
	}
	backup := root + "/backup.sqlite"
	if err := environment.Export(ctx, path, backup, true); err != nil {
		t.Fatal(err)
	}
	after, err := environment.PruneHistory(ctx, path, "lab", backup, policy, now, preview.Digest)
	if err != nil || after.Removed != preview.Candidates {
		t.Fatalf("prune %+v, %v", after, err)
	}
	q.Collection = first.Collection
	if rows, err := LookupRoutes(ctx, path, q); err != nil || len(rows) != 0 {
		t.Fatalf("retired route survived: %v %v", rows, err)
	}
	if rows, err := LookupRoutes(ctx, backup, q); err != nil || len(rows) != 1 || rows[0].Status != "matched" {
		t.Fatalf("private backup replay: %v, %v", rows, err)
	}
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
}

func TestRoutePointFreezesLogicalAreaAndUsesPhysicalGrant(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	q, d, c := samplePoint(t, "198.51.100.35", "blue")
	q.Switch, q.Region = "leaf", "west"
	d.Site = "campus"
	intent := &fabric.Intent{Regions: []*fabric.Region{{Name: "west", Switches: []*fabric.Switch{{Name: "leaf", Mgmt: fabric.Addr{Addr: d.Mgmt}}}}}}
	selected, area, ok := q.SelectPoint(intent, []nd.Device{d})
	if !ok || area != "west" || selected.Site != "campus" {
		t.Fatal(selected, area, ok)
	}
	row, err := PublishRoute(ctx, root, q, selected, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil || row.Region != "west" {
		t.Fatal(row, err)
	}
	intent.Regions[0].Name = "east"
	pinned := RouteQuery{Environment: "lab", Region: "west", IP: q.IP, VRF: q.VRF, Collection: row.Collection, Allow: func(d nd.Device) bool { return d.Site == "campus" }}
	if got, err := LookupRoutes(ctx, path, pinned); err != nil || len(got) != 1 || got[0].Region != "west" {
		t.Fatalf("bound scope %+v %v", got, err)
	}
	for _, region := range []string{"east", "campus"} {
		other := pinned
		other.Region = region
		if got, err := LookupRoutes(ctx, path, other); err != nil || len(got) != 0 {
			t.Fatalf("query reinterpreted old receipt %+v %v", got, err)
		}
	}
	pinned.Allow = func(d nd.Device) bool { return d.Site == "west" }
	if got, err := LookupRoutes(ctx, path, pinned); err != nil || len(got) != 0 {
		t.Fatalf("mapping widened authorization %+v %v", got, err)
	}
	intent.Regions = append(intent.Regions, &fabric.Region{Name: "west", Switches: intent.Regions[0].Switches})
	if _, _, ok := q.SelectPoint(intent, []nd.Device{d}); ok {
		t.Fatal("ambiguous point scope")
	}
}
