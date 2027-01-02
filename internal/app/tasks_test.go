package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	nboot "github.com/gatework/netops/v2/bootstrap"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func taskFixture(t *testing.T) string {
	t.Helper()
	at := time.Now().UTC().Add(-time.Minute)
	return publishTask(t, t.TempDir(), "batch", at)
}

func publishTask(t *testing.T, root, id string, at time.Time) string {
	t.Helper()
	m := domainMember(t, 1, at,
		domainTable{device.DimConfig, domainRead(t, "leaf.cfg")},
		domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")},
		domainTable{device.DimBGP, domainRead(t, "bgp.txt")},
		domainTable{device.DimNVEPeers, domainRead(t, "nve_peers.txt")},
		domainTable{device.DimOSPF, domainRead(t, "ospf.txt")},
		domainTable{device.DimVPC, domainRead(t, "vpc.txt")},
		domainTable{device.DimInterfaces, domainRead(t, "interfaces.txt")},
		domainTable{device.DimPortChannels, domainRead(t, "port_channels.txt")},
		domainTable{device.DimMACs, domainRead(t, "macs.txt")},
		domainTable{device.DimL2Routes, domainRead(t, "l2routes.txt")},
		domainTable{device.DimMACIPs, domainRead(t, "macip_new.txt")},
		domainTable{device.DimCDP, domainRead(t, "cdp.txt")})
	return domainPublish(t, root, id, at, m)
}

func TestFrozenTasks(t *testing.T) {
	t.Parallel()
	path := taskFixture(t)
	ctx := testCaller(t, "on-call", true)
	other := testCaller(t, "other", true)
	for _, tc := range []struct {
		name, action string
		q            InsightRequest
	}{
		{"local_endpoint", "endpoint.lookup", InsightRequest{IP: "10.10.100.22"}},
		{"remote_endpoint", "endpoint.lookup", InsightRequest{IP: "::ffff:10.10.100.21"}},
		{"gateway", "gateway.inspect", InsightRequest{VNI: 10100}},
		{"underlay_overlay", "peers.inspect", InsightRequest{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := tc.q
			q.Collection, q.Environment, q.Region, q.Limit = "batch", "lab", "dc1", 1
			p, err := ReadInsight(ctx, path, tc.action, q)
			if err != nil || p.Review == nil || len(p.Rows) != 1 || len(p.Evidence) == 0 {
				t.Fatalf("review=%+v gaps=%+v rows=%+v err=%v", p.Review, p.Gaps, p.Rows, err)
			}
			if p.Rows[0].Scope.Region != "dc1" || p.Rows[0].Scope.Device == "" {
				t.Fatalf("scope %v", p.Rows)
			}
			if tc.name == "remote_endpoint" && p.Rows[0].Item != "remote" {
				t.Fatalf("location %v", p.Rows)
			}
			n := 0
			for {
				b, err := json.Marshal(p)
				if err != nil || strings.Contains(string(b), "DC1-LEF") || strings.Contains(string(b), "5254.") || len(b) > 48<<10 {
					t.Fatalf("projection violation %v", err)
				}
				n += len(p.Rows)
				if p.NextCursor == "" {
					break
				}
				q.Cursor = p.NextCursor
				if _, err := ReadInsight(other, path, tc.action, q); !errors.Is(err, op.ErrArguments) {
					t.Fatalf("reused cursor: %v", err)
				}
				prev := p.Review
				p, err = ReadInsight(ctx, path, tc.action, q)
				if err != nil || p.Review == nil || prev.Total != p.Review.Total || prev.Verdict != p.Review.Verdict || n >= prev.Total {
					t.Fatalf("unstable cursor: %v", err)
				}
			}
			if n != p.Review.Total {
				t.Fatalf("read %d/%d", n, p.Review.Total)
			}
		})
	}
	q := InsightRequest{Collection: "batch", Environment: "lab", IP: "10.10.100.22"}
	if _, err := ReadInsight(testCaller(t, "viewer", false), path, "endpoint.lookup", q); !errors.Is(err, op.ErrDenied) {
		t.Errorf("no field grant: %v", err)
	}
	for _, bad := range []string{"", "fe80::12%en0", " 10.10.100.22", "garbage"} {
		q.IP = bad
		if _, err := ReadInsight(ctx, path, "endpoint.lookup", q); !errors.Is(err, op.ErrArguments) {
			t.Errorf("invalid query %q: %v", bad, err)
		}
	}
	q.IP = "10.10.100.22"
	q.Region = "other"
	p, err := ReadInsight(ctx, path, "endpoint.lookup", q)
	if err != nil || len(p.Rows) != 0 || p.Status() != "partial" {
		t.Errorf("cross-region leak: %+v %v", p, err)
	}
}

func TestPointTaskIdentity(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	q, d, c := samplePoint(t, "198.51.100.23", "blue")
	ctx := testCaller(t, "on-call", true)
	point, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, q.Environment)
	if err != nil {
		t.Fatal(err)
	}
	in := InsightRequest{Environment: q.Environment, Collection: point.Collection, IP: q.IP, VRF: q.VRF}
	p, err := ReadInsight(ctx, path, "route.lookup", in)
	if err != nil || len(p.Rows) != 1 || len(p.Evidence) != 1 || p.Rows[0].Switch != "" || p.Rows[0].NextHop == nil || p.Rows[0].NextHop.Metric != 50 {
		t.Fatalf("point reply %v %v", p, err)
	}
	ref := InsightRequest{Environment: q.Environment, Collection: point.Collection, Evidence: p.Evidence[0].ID}
	explained, err := ReadInsight(ctx, path, "evidence.explain", ref)
	if err != nil || len(explained.Evidence) != 1 || explained.Evidence[0] != p.Evidence[0] {
		t.Fatalf("broken point evidence reference: %+v %v", explained, err)
	}
	hidden := (op.Operation{}).WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	denied, err := ReadInsight(hidden, path, "evidence.explain", ref)
	if err != nil || len(denied.Evidence) > 0 || denied.Status() != "partial" {
		t.Fatalf("unscoped point reference: %+v %v", denied, err)
	}
	p, err = ReadInsight(hidden, path, "route.lookup", in)
	if err != nil || p.Status() != "partial" || len(p.Rows)+len(p.Evidence) != 0 {
		t.Fatalf("hidden point %v %v", p, err)
	}
	in.IP = "198.51.100.24"
	p, err = ReadInsight(ctx, path, "route.lookup", in)
	if err != nil || p.Status() != "partial" || len(p.Rows)+len(p.Evidence) != 0 {
		t.Fatalf("neighboring IP reused %v %v", p, err)
	}
}

func TestExpiredNegativeRoute(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	q, d, c := samplePoint(t, "198.51.100.23", "blue")
	c.Outputs[0].RecordedAt = c.Outputs[0].RecordedAt.Add(-4 * time.Hour)
	c.Outputs[1].RecordedAt = c.Outputs[1].RecordedAt.Add(-4 * time.Hour)
	c.Outputs[1].Raw = "IP Route Table for VRF \"blue\"\nRoute not found"
	ctx := testCaller(t, "on-call", true)
	row, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, q.Environment)
	if err != nil {
		t.Fatal(err)
	}
	req := InsightRequest{Environment: q.Environment, Collection: row.Collection, IP: q.IP, VRF: q.VRF}
	p, err := ReadInsight(ctx, path, "route.lookup", req)
	if err != nil || p.Review == nil {
		t.Fatalf("bad page %v", err)
	}
	if p.Status() != "partial" || p.Review.Verdict != "unknown" || len(p.Rows) != 1 || !p.Rows[0].Stale || p.Rows[0].Status != "not_found" {
		t.Error("stale negative verdict")
	}
}

func taskFleet(t *testing.T, n int) string {
	t.Helper()
	var members []environment.Member
	at := time.Now().UTC().Add(-time.Minute)
	for i := 1; i <= n; i++ {
		cfg := strings.NewReplacer("DC1-LEF01", fmt.Sprintf("DC1-LEF%02d", i), "198.51.100.11/24", fmt.Sprintf("198.51.100.%d/24", i+10)).Replace(domainRead(t, "leaf.cfg"))
		mac := strings.ReplaceAll(domainRead(t, "macip_new.txt"), "10.10.100.22", fmt.Sprintf("10.10.100.%d", i+30))
		members = append(members, domainMember(t, i, at,
			domainTable{device.DimConfig, cfg},
			domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")},
			domainTable{device.DimVPC, domainRead(t, "vpc.txt")},
			domainTable{device.DimPortChannels, domainRead(t, "port_channels.txt")},
			domainTable{device.DimMACs, domainRead(t, "macs.txt")},
			domainTable{device.DimL2Routes, domainRead(t, "l2routes.txt")},
			domainTable{device.DimMACIPs, mac}))
	}
	return domainPublish(t, t.TempDir(), "batch", at, members...)
}

func TestReviewMultiDeviceReferences(t *testing.T) {
	t.Parallel()
	path := taskFleet(t, 7)
	for i := 1; i <= 7; i++ {
		req := InsightRequest{Environment: "lab", Collection: "batch", IP: fmt.Sprintf("10.10.100.%d", i+30)}
		p, err := ReadInsight(testCaller(t, "on-call", true), path, "endpoint.lookup", req)
		if err != nil || len(p.Rows) == 0 {
			t.Fatalf("missing rows %d %v", i, err)
		}
		for _, row := range p.Rows {
			if row.IP != req.IP {
				continue
			}
			refs := 0
			for _, ev := range p.Evidence {
				if ev.Device == row.Scope.Device && ev.Dimension == string(device.DimMACIPs) {
					refs++
				}
			}
			if refs == 0 {
				t.Errorf("query %d without MACIP proof, evidence %d/%d", i, len(p.Evidence), p.Review.EvidenceCount)
			}
		}
	}
}

func TestTaskPageReferences(t *testing.T) {
	t.Parallel()
	path := taskFleet(t, 35)
	req := InsightRequest{Environment: "lab", Collection: "batch", IP: "10.10.100.21", Limit: 100}
	ctx := testCaller(t, "on-call", true)
	found, missing, pages := 0, 0, 0
	for {
		p, err := ReadInsight(ctx, path, "endpoint.lookup", req)
		if err != nil || len(p.Rows) == 0 {
			t.Fatalf("bad page %v", err)
		}
		pages++
		for _, row := range p.Rows {
			if row.IP != req.IP {
				continue
			}
			found++
			refs := 0
			for _, ev := range p.Evidence {
				if ev.Device == row.Scope.Device && ev.Dimension == string(device.DimMACIPs) {
					refs++
				}
			}
			if refs == 0 {
				missing++
			}
		}
		if p.NextCursor == "" {
			break
		}
		if pages > 45 {
			t.Fatal("no progress")
		}
		req.Cursor = p.NextCursor
	}
	t.Logf("pages=%d matches=%d rows without MACIP refs=%d", pages, found, missing)
	if found != 35 || missing != 0 || pages < 2 {
		t.Fail()
	}
}

func TestRouteReusePolicy(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	ctx := testCaller(t, "on-call", true)
	q, d, c := samplePoint(t, "198.51.100.23", "blue")
	for i := range c.Outputs {
		c.Outputs[i].RecordedAt = c.Outputs[i].RecordedAt.Add(-30 * time.Minute)
	}
	row, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, q.Environment)
	if err != nil {
		t.Fatal(err)
	}
	req := InsightRequest{Environment: q.Environment, Collection: row.Collection, IP: q.IP, VRF: q.VRF}
	p, err := ReadInsight(ctx, path, "route.lookup", req)
	if err != nil || len(p.Rows) != 1 || len(p.Evidence) != 1 || p.Rows[0].Stale || p.Evidence[0].Freshness != "fresh" {
		t.Fatalf("defaults: %+v %v", p, err)
	}
	layout := nboot.Env{App: "fabric", Home: root, Environ: map[string]string{"GATEWORK_CONFIG_HOME": root}}
	if err := os.WriteFile(filepath.Join(root, "netops.yml"), []byte("environments:\n  lab:\n    inventory: lab.yml\n    runtime_ttl: 10m\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := req.BindRoutePolicy(ctx, layout, "route.lookup"); err != nil {
		t.Fatal(err)
	}
	p, err = ReadInsight(ctx, path, "route.lookup", req)
	if err != nil || len(p.Rows) != 1 || len(p.Evidence) != 1 || !p.Rows[0].Stale || p.Evidence[0].Freshness != "stale" {
		t.Fatalf("explicit: %+v %v", p, err)
	}
	ref := InsightRequest{Environment: q.Environment, Collection: row.Collection, Evidence: p.Evidence[0].ID}
	if err := ref.BindRoutePolicy(ctx, layout, "evidence.explain"); err != nil {
		t.Fatal(err)
	}
	explain, err := ReadInsight(ctx, path, "evidence.explain", ref)
	if err != nil || len(explain.Evidence) != 1 || explain.Evidence[0] != p.Evidence[0] {
		t.Fatalf("receipt: %+v %v", explain, err)
	}
}

func TestPeerDiscoverySelection(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	lldp := domainTable{device.DimLLDP, domainRead(t, "lldp.txt")}
	cdp := domainTable{device.DimCDP, domainRead(t, "cdp.txt")}
	for _, tc := range []struct {
		name, want string
		tables     []domainTable
	}{
		{"lldp", "lldp", []domainTable{lldp}},
		{"cdp", "cdp", []domainTable{cdp}},
		{"both", "lldp", []domainTable{cdp, lldp}},
		{"stale", "cdp", []domainTable{lldp, cdp}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tables := []domainTable{{device.DimConfig, domainRead(t, "leaf.cfg")}, {device.DimInterfaces, domainRead(t, "interfaces.txt")}}
			clocks := map[evidence.Dimension]time.Time{}
			if tc.name == "stale" {
				clocks[device.DimLLDP] = at.Add(-riskMaxAge - time.Hour)
			}
			m := domainMemberClocks(t, 1, at, clocks, append(tables, tc.tables...)...)
			path := domainPublish(t, t.TempDir(), "batch", at, m)
			ctx := testCaller(t, "reader", true)
			w, err := ReadWorkflow(ctx, path, WorkflowRequest{Environment: "lab", Task: "peers", Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, row := range w.Rows {
				if row.Protocol == "cdp" || row.Protocol == "lldp" {
					if row.Protocol != tc.want || row.Item != tc.want {
						t.Fatal(row)
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %s: rows=%+v gaps=%+v", tc.want, w.Rows, w.Gaps)
			}
			for _, g := range w.Gaps {
				if g.Dimension == "cdp" || g.Dimension == "lldp" {
					t.Fatal(g)
				}
			}
		})
	}
}
