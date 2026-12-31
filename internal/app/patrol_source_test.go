package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/netops/v2/assess"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/environment"
)

func TestPatrolObservationScope(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "on-call", false)
	q := patrol.Query{Environment: "lab", Path: filepath.Join(t.TempDir(), "lab.sqlite")}
	if p, err := Patrol(ctx, q); err != nil || p.Checked != 0 || len(p.Gaps) == 0 {
		t.Fatalf("missing database: %+v %v", p, err)
	}
	if _, err := os.Stat(q.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created database")
	}
	q.Path = taskFleet(t, 2)
	limited := (op.Operation{}).WithDeviceAuthorization(ctx, func(module string, d nd.Device) bool { return module == "fabric" && d.Name == "DC1-LEF01" })
	p, err := Patrol(limited, q)
	if err != nil || p.Checked != 1 || p.Comparable || p.After != "batch" || p.Source != "observation" || p.ObservedAt.IsZero() {
		t.Fatalf("latest: %+v %v", p, err)
	}
	for _, v := range p.Items {
		if v.Change != "incomparable" || v.Region != "dc1" {
			t.Fatalf("asserted transition: %+v", v)
		}
	}
	b, err := json.Marshal(p)
	if err != nil || strings.Contains(string(b), "DC1-LEF") || strings.Contains(string(b), "198.51.100.") {
		t.Fatal("identity escaped")
	}
	for _, q.Region = range []string{"dc2", "dc3"} {
		p, err = Patrol(limited, q)
		if err != nil || p.Checked != 0 || p.After != "" || len(p.Items) > 0 || len(p.Gaps) == 0 {
			t.Fatalf("unknown area: %+v %v", p, err)
		}
	}
	q.Region = ""
	q.After = "batch"
	denied := (op.Operation{}).WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	if p, err := Patrol(denied, q); err != nil || p.After != "" || p.Checked != 0 || len(p.Gaps) == 0 {
		t.Fatalf("unauthorized: %+v %v", p, err)
	}
	q.Now = time.Now().UTC().Add(49 * time.Hour)
	if p, err := Patrol(ctx, q); err != nil || !slices.Contains(p.Gaps, "stale_evidence") {
		t.Fatalf("stale: %+v %v", p, err)
	}
}

func TestPatrolRechecksEveryFailureClock(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-13 * time.Minute)
	path := vniClocks(t, root, "a", at, 1, 3, 4, false)
	vniClocks(t, root, "b", at, 1, 6, 7, false)
	vniClocks(t, root, "c", at, 2, 5, 9, true)
	vniClocks(t, root, "d", at, 4, 8, 10, true)
	q := patrol.Query{Path: path, Environment: "lab", Region: "dc1", Before: "a"}
	for _, tc := range []struct{ id, change, status string }{{"b", "incomparable", "fail"}, {"c", "incomparable", "unknown"}, {"d", "resolved", "pass"}} {
		q.After = tc.id
		changes, err := CompareOutcomes(t.Context(), path, "lab", q.Before, q.After, "", "")
		if err != nil {
			t.Fatal(err)
		}
		j := slices.IndexFunc(changes, func(v assess.Transition) bool {
			return v.Before != nil && v.Before.Rule == string(check.RuleVNINotOperational) && v.Before.Status == "fail"
		})
		if j < 0 || changes[j].State != tc.change {
			t.Fatalf("full-source comparison disagrees for %s: %+v", tc.id, changes)
		}
		p, err := Patrol(testCaller(t, "on-call", false), q)
		if err != nil || !p.Comparable || p.After != q.After || p.Before != q.Before || p.Source != "pinned" {
			t.Fatalf("pair %s: %+v %v", tc.id, p, err)
		}
		i := slices.IndexFunc(p.Items, func(it patrol.Item) bool {
			return it.Rule == string(check.RuleVNINotOperational) && strings.Contains(it.Summary, "10200")
		})
		if i < 0 || p.Items[i].Change != tc.change || p.Items[i].Status != tc.status || len(p.Items[i].Evidence) == 0 {
			t.Fatalf("pair %s: %+v", tc.id, p.Items)
		}
		if tc.status == "fail" {
			replay := q
			replay.Review = true
			v, err := Patrol(testCaller(t, "other", false), replay)
			if err != nil || p.Items[i].Identity == "" || !slices.ContainsFunc(v.Items, func(item patrol.Item) bool {
				return item.Rule == p.Items[i].Rule && item.Identity == p.Items[i].Identity
			}) {
				t.Fatal("patrol did not preserve the risk selector", err)
			}
		}
	}
	q.After, q.Before = "a", "d"
	if p, err := Patrol(testCaller(t, "on-call", false), q); err != nil || p.Comparable || !slices.Contains(p.Gaps, "batch_not_newer") {
		t.Fatalf("backwards pair: %+v %v", p, err)
	}
}

func TestGatewayTargetRetainsLocalIntent(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	at := time.Now().UTC().Add(-time.Minute)
	body, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	registerActive(t, path, "intent", "r1", string(body))
	refs, err := References(t.Context(), path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.ReplaceAll(domainRead(t, "leaf.cfg"), "10.10.100.1/24", "10.10.100.2/24")
	m := domainMember(t, 1, at, domainTable{device.DimConfig, cfg})
	BindReferences(&m, refs)
	domainPublish(t, root, "batch", at, m)
	q := InsightRequest{Collection: "batch", Kind: "switch"}
	objects := domainQuery(t, path, "object.resolve", q)
	if len(objects.Objects) != 1 {
		t.Fatal(objects.Gaps)
	}
	q.Kind = ""
	q.Subject = objects.Objects[0].Scope.Device
	q.VNI = 10100
	p := domainQuery(t, path, "gateway.inspect", q)
	if p.Review.Verdict != "fail" || len(p.Rows) == 0 || p.Rows[0].Status != "fail" {
		t.Fatalf("lost local check: %+v %+v", p.Rows, p.Gaps)
	}
	for _, row := range p.Rows {
		if row.Scope.Device != q.Subject || row.Actual != "" || row.Expected != "" {
			t.Fatalf("unscoped row: %+v", row)
		}
	}
}

func TestInspectionFiltersAndEmptyProof(t *testing.T) {
	t.Parallel()
	path := taskFixture(t)
	ctx := testCaller(t, "on-call", true)
	q := InsightRequest{Environment: "lab", Collection: "batch", Layer: "overlay", Protocol: "bgp"}
	p, err := ReadInsight(ctx, path, "peers.inspect", q)
	if err != nil || len(p.Rows) == 0 || len(p.Evidence) == 0 {
		t.Fatalf("BGP: %+v %v", p, err)
	}
	for _, r := range p.Rows {
		if r.Protocol != "bgp" || r.Layer != "overlay" {
			t.Fatal(r)
		}
	}
	for _, r := range p.Evidence {
		if r.Dimension != string(device.DimBGP) && r.Dimension != "configuration" {
			t.Fatal(r)
		}
	}
	q.FailuresOnly = true
	filtered, err := ReadInsight(ctx, path, "peers.inspect", q)
	if err != nil || filtered.Review.Total != p.Review.Total || filtered.Review.Verdict != p.Review.Verdict || len(filtered.Evidence) == 0 {
		t.Fatalf("filter changed verdict: %+v %v", filtered, err)
	}
	for _, r := range filtered.Rows {
		if r.Status != "fail" {
			t.Fatal(r)
		}
	}
	q.Issues = true
	if _, err = ReadInsight(ctx, path, "peers.inspect", q); !errors.Is(err, op.ErrArguments) {
		t.Fatal("exclusive filters accepted")
	}
	q.Issues = false
	q.Layer = "underlay"
	if _, err = ReadInsight(ctx, path, "peers.inspect", q); !errors.Is(err, op.ErrArguments) {
		t.Fatal("underlay EVPN accepted")
	}
	q = InsightRequest{Environment: "lab", Collection: "batch", IP: "192.0.2.250"}
	p, err = ReadInsight(ctx, path, "endpoint.lookup", q)
	if err != nil || len(p.Rows) != 0 || len(p.Evidence) == 0 || len(p.Evidence) > taskEvidenceLimit {
		t.Fatalf("negative lookup: %+v %v", p, err)
	}
}

func TestRouteReceiptDiscovery(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "on-call", true)
	root := t.TempDir()
	q, d, c := samplePoint(t, "198.51.100.23", "blue")
	v, err := PublishRoute(ctx, root, q, d, c, c.Outputs[0].RecordedAt, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(root, q.Environment)
	if err != nil {
		t.Fatal(err)
	}
	in := InsightRequest{Environment: q.Environment, VRF: q.VRF, IP: q.IP}
	p, err := ReadInsight(ctx, path, "route.receipts", in)
	if err != nil || len(p.Receipts) != 1 || len(p.Actions) != 1 || len(p.Evidence) != 1 || p.Receipts[0].Collection != v.Collection || p.Evidence[0].Collection != v.Collection || p.Actions[0].Arguments["collection_id"] != v.Collection {
		t.Fatalf("directory: %+v %v", p, err)
	}
	if _, err := ReadInsight(testCaller(t, "on-call", false), path, "route.receipts", in); !errors.Is(err, op.ErrDenied) {
		t.Fatal("IP scope ignored", err)
	}
	hidden := (op.Operation{}).WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	p, err = ReadInsight(hidden, path, "route.receipts", in)
	if err != nil || len(p.Receipts) != 0 || len(p.Evidence) != 0 || len(p.Actions) != 0 {
		t.Fatal("identity escaped", err)
	}
	pat, err := Patrol(ctx, patrol.Query{Path: path, Environment: q.Environment})
	if err != nil || pat.After != "" || pat.Checked != 0 || len(pat.Gaps) == 0 {
		t.Fatalf("point query counted as patrol: %+v %v", pat, err)
	}
}

func TestPatrolEphemeralCLIStable(t *testing.T) {
	t.Parallel()
	q := patrol.Query{Path: taskFixture(t), Environment: "lab", Now: time.Now().UTC()}
	a, err := ReadPatrol(t.Context(), q)
	if err != nil || len(a.Items) == 0 || !slices.Contains(a.Gaps, "identity_key_unavailable") {
		t.Fatal(a, err)
	}
	b, err := ReadPatrol(t.Context(), q)
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("unstable CLI paging", err)
	}
	for _, item := range b.Items {
		if item.Subject != "DC1-LEF01" || len(item.Evidence) != 0 {
			t.Fatal("unexpected local reference", item)
		}
	}
	q.Assistant = true
	if _, err := ReadPatrol(t.Context(), q); !errors.Is(err, op.ErrDenied) {
		t.Fatal("assistant obtained local identity", err)
	}
}

func TestReviewChangesRequireSamePeerAndNewerProof(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	root := t.TempDir()
	nve := domainRead(t, "nve_peers.txt")
	cfg := domainRead(t, "leaf.cfg")
	for n, raw := range []string{nve, strings.Replace(nve, "Down", "Up  ", 1), strings.Replace(nve, "10.0.1.13 ", "10.0.1.14 ", 1), nve} {
		at := now.Add(time.Duration(n-5) * time.Minute)
		seen := at
		if n == 3 {
			seen = now.Add(-5 * time.Minute)
		}
		m := domainMemberClocks(t, 1, at, map[evidence.Dimension]time.Time{device.DimNVEPeers: seen}, domainTable{device.DimConfig, cfg}, domainTable{device.DimNVEPeers, raw})
		domainPublish(t, root, []string{"a", "b", "c", "d"}[n], at, m)
	}
	q := patrol.Query{Review: true, Environment: "lab", Path: filepath.Join(root, "lab.sqlite"), Before: "a", Now: now}
	for _, tc := range []struct{ after, status, change string }{{"b", "pass", "resolved"}, {"c", "unknown", "incomparable"}, {"d", "fail", "incomparable"}} {
		q.After = tc.after
		p, err := Patrol(testCaller(t, "on-call", false), q)
		if err != nil {
			t.Fatal(err)
		}
		var rows []patrol.Item
		for _, v := range p.Items {
			if v.Rule == "fabric.nve.nve" {
				rows = append(rows, v)
			}
		}
		if !slices.ContainsFunc(rows, func(v patrol.Item) bool { return v.Status == tc.status && v.Change == tc.change && v.Identity != "" }) {
			t.Errorf("pair %s: %+v", tc.after, rows)
		}
		if tc.status == "fail" {
			checkPatrolHandoff(t, q, rows, "fabric.nve.nve")
		}
		for _, v := range rows {
			if strings.Contains(v.Identity, "10.0.") || strings.Contains(v.Summary, "10.0.") {
				t.Fatal("address leaked")
			}
		}
	}
}

func TestReviewGatewayUsesVerifiedIntent(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	at := time.Now().UTC().Add(-5 * time.Minute)
	body, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	registerActive(t, path, "intent", "i1", string(body))
	refs, err := References(t.Context(), path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	for n, id := range []string{"a", "b"} {
		when := at.Add(time.Duration(n) * time.Minute)
		cfg := domainRead(t, "leaf.cfg")
		if n == 0 {
			cfg = strings.ReplaceAll(cfg, "10.10.100.1/24", "10.10.100.2/24")
		}
		m := domainMember(t, 1, when, domainTable{device.DimConfig, cfg})
		BindReferences(&m, refs)
		domainPublish(t, root, id, when, m)
	}
	q := patrol.Query{Review: true, Environment: "lab", Path: path, Before: "a", After: "b"}
	p, err := Patrol(testCaller(t, "on-call", false), q)
	if err != nil || !slices.ContainsFunc(p.Items, func(i patrol.Item) bool {
		return i.Rule == "fabric.gateway.addresses" && i.Change == "resolved" && i.Status == "pass" && i.Layer == "configuration" && len(i.Evidence) == 2
	}) {
		t.Errorf("configuration review: %+v %v", p.Items, err)
	}
}

func checkPatrolHandoff(t *testing.T, q patrol.Query, rows []patrol.Item, rule string) {
	t.Helper()
	q.Review = false
	report, err := Patrol(testCaller(t, "other", false), q)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range report.Items {
		if item.Rule != rule || item.Status != "fail" {
			continue
		}
		if item.Identity == "" || !slices.ContainsFunc(rows, func(v patrol.Item) bool {
			return v.Rule == item.Rule && v.Region == item.Region && v.Identity == item.Identity && slices.Equal(v.Dimensions, item.Dimensions)
		}) {
			t.Fatal("patrol and review have different identities")
		}
		return
	}
	t.Fatalf("missing patrol failure for %s", rule)
}
