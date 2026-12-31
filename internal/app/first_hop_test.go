package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestFirstHopPinnedEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Hour)
	svi, vni := at.Add(time.Minute), at.Add(2*time.Minute)
	cfg := strings.ReplaceAll(domainRead(t, "leaf.cfg"), "10.10.100.1/24", "10.10.100.2/24")
	m := domainMemberClocks(t, 1, at, map[evidence.Dimension]time.Time{device.DimInterfaces: svi, device.DimNVEVNIs: vni},
		domainTable{device.DimConfig, cfg}, domainTable{device.DimInterfaces, domainRead(t, "interfaces.txt")}, domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")})
	path := domainPublish(t, root, "before", at, m)
	body, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	registerActive(t, path, "intent", "v1", string(body))
	refs, err := References(t.Context(), path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	again := domainMember(t, 1, at.Add(3*time.Minute), domainTable{device.DimConfig, cfg})
	BindReferences(&again, refs)
	domainPublish(t, root, "after", at.Add(3*time.Minute), again)
	req := FirstHopRequest{DBPath: path, CollectionID: "before", Region: "dc1", VRF: "PROD", VNI: 10100, VLAN: 100}
	read := func(req FirstHopRequest) FirstHopRow {
		t.Helper()
		p, err := InspectFirstHop(t.Context(), req)
		if err != nil || len(p.Rows) != 1 {
			t.Fatalf("missing gateway: %+v %v", p, err)
		}
		return p.Rows[0]
	}
	got := read(req)
	if got.DeviceKey != m.Receipt.DeviceKey() || got.Interface != "Vlan100" || got.Mode != "anycast" || got.Address != "10.10.100.2" || got.Prefix != "10.10.100.2/24" || got.Status != "observed" || got.Reason != "no_intent" || !got.ObservedAt.Equal(at) || !got.SVIObservedAt.Equal(svi) || !got.VNIObservedAt.Equal(vni) || got.SVIStatus != "ok" || got.VNIStatus != "ok" {
		t.Fatalf("confused historical and active intent or command clocks: %+v", got)
	}
	req.CollectionID = "after"
	got = read(req)
	if got.Status != "fail" || got.Address != "10.10.100.2" || got.SVIStatus != "unknown" || got.VNIStatus != "unknown" || !got.SVIObservedAt.IsZero() || !got.VNIObservedAt.IsZero() {
		t.Fatalf("inferred runtime from intent or an older batch: %+v", got)
	}
	req.CollectionID, req.VLAN, req.VNI = "before", 101, 10101
	got = read(req)
	if got.Status != "observed" || got.VNIStatus != "fail" || got.VNIReason != "vni_down" {
		t.Fatalf("runtime modified configuration verdict: %+v", got)
	}
}

func TestFirstHopScopeAndIsolation(t *testing.T) {
	t.Parallel()
	path := taskFleet(t, 2)
	ctx := testCaller(t, "viewer", true)
	req := FirstHopRequest{DBPath: path, CollectionID: "batch", VLAN: 100}
	if _, err := InspectFirstHop(testCaller(t, "hidden", false), req); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("field permission %v", err)
	}
	only := func(id string) context.Context {
		return (op.Operation{}).WithDeviceAuthorization(ctx, func(module string, d nd.Device) bool { return module == "fabric" && d.ID == id })
	}
	p, err := InspectFirstHop(only("leaf-1"), req)
	if err != nil || len(p.Rows) != 1 {
		t.Fatalf("authorized member %+v, %v", p, err)
	}
	req.Selector, err = nd.ParseSelector("id=leaf-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []context.Context{only("leaf-2"), environment.WithPrivateEnvironment(ctx, "foreign")} {
		if p, err := InspectFirstHop(c, req); err != nil || len(p.Rows) > 0 {
			t.Fatalf("selector escaped: %+v %v", p, err)
		}
	}
	for _, alter := range []func(*FirstHopRequest){
		func(q *FirstHopRequest) { q.Region = "other" }, func(q *FirstHopRequest) { q.VRF = "other" },
		func(q *FirstHopRequest) { q.VNI = 10101 }, func(q *FirstHopRequest) { q.CollectionID = "missing" },
	} {
		q := req
		alter(&q)
		if p, err := InspectFirstHop(ctx, q); err != nil || len(p.Rows) > 0 {
			t.Fatalf("scope escaped: %+v %v", p, err)
		}
	}
	req.DBPath = filepath.Join(t.TempDir(), "missing.sqlite")
	if _, err := InspectFirstHop(ctx, req); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected database result %v", err)
	}
}

func TestFirstHopSeparateGatewayAddresses(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	body, err := os.ReadFile("../../testdata/intent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	registerActive(t, path, "intent", "v1", string(body))
	refs, err := References(t.Context(), path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour)
	publish := func(id, cfg string) {
		t.Helper()
		m := domainMember(t, 1, at,
			domainTable{device.DimConfig, cfg},
			domainTable{device.DimInterfaces, domainRead(t, "interfaces.txt")},
			domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")})
		BindReferences(&m, refs)
		domainPublish(t, root, id, at, m)
	}
	read := func(q FirstHopRequest) []FirstHopRow {
		t.Helper()
		p, err := InspectFirstHop(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		return p.Rows
	}
	cfg := domainRead(t, "leaf.cfg")
	q := FirstHopRequest{DBPath: path, Region: "dc1", VRF: "PROD", VLAN: 100, VNI: 10100}
	for _, tc := range []struct{ id, ip, status string }{
		{"matched", "10.10.100.1", "ok"},
		{"different", "10.10.100.2", "fail"},
	} {
		publish(tc.id, strings.Replace(cfg, "10.10.100.1/24", tc.ip+"/24\n  ip address 10.30.0.1/24 secondary", 1))
		q.CollectionID = tc.id
		rows := read(q)
		if len(rows) != 2 || rows[0].Address != tc.ip || rows[0].Status != tc.status {
			t.Fatalf("%s primary %+v", tc.id, rows)
		}
		want := rows[0]
		want.Address, want.Prefix = "10.30.0.1", "10.30.0.1/24"
		want.Status, want.Reason = "observed", "unmanaged"
		if rows[1] != want {
			t.Errorf("%s secondary %+v want %+v", tc.id, rows[1], want)
		}
	}
	before, _, _ := strings.Cut(cfg, "interface Vlan100\n")
	_, after, _ := strings.Cut(cfg, "interface Vlan101\n")
	publish("missing", before+"interface Vlan101\n"+after)
	q.CollectionID = "missing"
	rows := read(q)
	if len(rows) != 1 || rows[0].Status != "fail" || rows[0].Reason != "missing_svi" || rows[0].Address != "" || rows[0].Prefix != "" || !rows[0].ObservedAt.Equal(at) {
		t.Errorf("missing SVI must retain the confirmed failure without a planned address: %+v", rows)
	}
	q.VRF = "other"
	if rows := read(q); len(rows) != 0 {
		t.Errorf("missing SVI escaped VRF scope: %+v", rows)
	}
	q.VRF, q.VNI, q.VLAN = "", 0, 0
	for _, row := range read(q) {
		if row.Address == "" {
			t.Errorf("unscoped query returned missing SVI as an address candidate: %+v", row)
		}
	}
}
