package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
)

func TestRoutedTransitAndRealLayerConflict(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	cfg := domainRead(t, "leaf.cfg")
	nve := domainRead(t, "nve_vni.txt")
	for _, tc := range []struct{ name, body, want string }{
		{"routed", nve, "pass"},
		{"wrong-vrf", strings.Replace(nve, "[PROD]", "[GUEST]", 1), "fail"},
		{"competing-layer", strings.Replace(nve, "L3 [PROD]", "L2 [999]", 1), "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := domainPublish(t, t.TempDir(), "routing", at, domainMember(t, 1, at, domainTable{device.DimConfig, cfg}, domainTable{device.DimNVEVNIs, tc.body}))
			p := domainQuery(t, db, "risk.evaluate", InsightRequest{Collection: "routing", Rule: "segment_mapping_conflict", VLAN: 999})
			if len(p.Findings) != 1 || p.Findings[0].Verdict != tc.want {
				t.Fatalf("routed binding %+v", p)
			}
			if tc.want == "pass" {
				p = domainQuery(t, db, "object.resolve", InsightRequest{Collection: "routing", VNI: 50000})
				if slices.ContainsFunc(p.Objects, func(o ObjectRef) bool { return o.Kind == "l2_vni" }) {
					t.Fatal("fabricated L2 service", p.Objects)
				}
				p = domainQuery(t, db, "relation.list", InsightRequest{Collection: "routing", Predicate: "mapped_to"})
				if !slices.ContainsFunc(p.Relations, func(r Relation) bool {
					return r.From.Kind == "vrf" && r.From.Scope.VRF == "PROD" && r.To.Kind == "l3_vni" && r.To.Scope.VNI == 50000
				}) {
					t.Fatal("missing VRF ownership", p.Relations)
				}
			}
		})
	}
}

func TestScopedAttachmentNeedsDomainProof(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	cfg := "hostname DC1-LEF01\ninterface nve1\nvlan 100\n  vn-segment 10100\ninterface Vlan100\n  vrf member PROD\n"
	nve := "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10100 UnicastBGP Up CP L2 [100] SA\n"
	for _, conflict := range []bool{false, true} {
		body := nve
		if conflict {
			body = strings.Replace(nve, "10100", "10101", 1)
		}
		db := domainPublish(t, t.TempDir(), "scope", at, domainMember(t, 1, at, domainTable{device.DimConfig, cfg}, domainTable{device.DimNVEVNIs, body}, domainTable{device.DimMACs, domainRead(t, "macs.txt")}))
		p := domainQuery(t, db, "endpoint.attachments", InsightRequest{Collection: "scope"})
		for _, e := range p.Relations {
			if e.From.Scope.VLAN == 0 {
				t.Fatal("routed or supervisor MAC reported as an endpoint")
			}
		}
		p = domainQuery(t, db, "endpoint.attachments", InsightRequest{Collection: "scope", VRF: "PROD", VNI: 10100})
		if conflict {
			if p.Coverage != "partial" || !slices.ContainsFunc(p.Gaps, func(g Gap) bool { return g.Code == "segment_mapping_conflict" }) {
				t.Fatal("silent scoped absence", p)
			}
			continue
		}
		if len(p.Relations) != 2 || p.Status() != "ok" {
			t.Fatal("missing coherent bindings", p)
		}
		for _, edge := range p.Relations {
			if edge.Source != "derived" || len(edge.EvidenceIDs) != 3 {
				t.Fatalf("incomplete support %+v", edge)
			}
		}
	}
}

func TestPreviewBindsTargetAndSourceRuntime(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	source := domainRead(t, "leaf.cfg")
	target := strings.NewReplacer("DC1-LEF01", "DC1-LEF02", "198.51.100.11/24", "198.51.100.12/24", "  vn-segment 10100\n", "").Replace(source)
	const header = "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\n"
	const up = "nve1 10100 UnicastBGP Up CP L2 [100] SA\n"
	const other = "nve1 10101 UnicastBGP Up CP L2 [101] SA\n"
	for _, tc := range []struct{ name, src, dst, want, reason string }{
		{"healthy", up, other, "ready", ""},
		{"wrong mapping", up, "nve1 30100 UnicastBGP Up CP L2 [100] SA\n", "blocked", "segment_mapping_conflict"},
		{"absent source", other, other, "blocked", "vni_not_operational"},
		{"source down", strings.Replace(up, "Up", "Down", 1), other, "blocked", "vni_down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := domainPublish(t, t.TempDir(), "preview", at,
				domainMember(t, 1, at, domainTable{device.DimConfig, source}, domainTable{device.DimNVEVNIs, header + tc.src}),
				domainMember(t, 2, at, domainTable{device.DimConfig, target}, domainTable{device.DimNVEVNIs, header + tc.dst}))
			objects := domainQuery(t, db, "object.resolve", InsightRequest{Collection: "preview", Kind: "vlan", VLAN: 100})
			q := InsightRequest{Collection: "preview", VNI: 10100, Change: "vlan_vni_add"}
			for _, o := range objects.Objects {
				if o.Scope.VNI == 10100 {
					q.Source = o.Scope.Device
				} else {
					q.Target = o.Scope.Device
				}
			}
			p := domainQuery(t, db, "change.preview", q)
			if p.Preview == nil || p.Preview.Disposition != tc.want || p.Preview.Reason != tc.reason || len(p.Evidence) != 4 {
				t.Fatalf("preview %+v evidence %+v", p.Preview, p.Evidence)
			}
		})
	}
}

func TestImpactRequestsStandbyEvidence(t *testing.T) {
	t.Parallel()
	if !slices.Contains(MaintenanceDimensions(), device.DimNVEVNIs) {
		t.Fatal("impact omitted peer NVE evidence")
	}
}
