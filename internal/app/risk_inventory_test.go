package app

import (
	"testing"
	"time"

	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// BenchmarkRiskInventoryPair covers a scoped comparison of two batches
// with a stable roster. Both batches must authorize every member.
func BenchmarkRiskInventoryPair(b *testing.B) {
	const n = 64
	root := b.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	path := publish(b, root, "down", "Down", at, n, true)
	publish(b, root, "up", "Up", at.Add(time.Second), n, true)
	count := 0
	ctx := (op.Operation{}).WithDeviceAuthorization(testCaller(b, "operator", false), func(module string, d nd.Device) bool {
		count++
		return module == "fabric" && d.Site == "dc1"
	})
	q := InsightRequest{Environment: "lab", Before: evaluationID("down", rules), After: evaluationID("up", rules), Limit: 1}
	b.ReportAllocs()
	for b.Loop() {
		count = 0
		page, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil || len(page.Findings) != 1 || count != 2*n || page.NextCursor == "" {
			b.Fatalf("comparison failed: %d findings, %d authorization checks, %v", len(page.Findings), count, err)
		}
	}
}

func TestRiskComparisonReauthorizesBothRosters(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	publishPair := func(id, state string, at time.Time, move bool) string {
		t.Helper()
		var members []environment.Member
		for i := range 2 {
			m := member(t, i, state, at, false)
			m.Receipt.Device.Labels = map[string]string{"owner": "blue"}
			if move && i == 1 {
				m.Receipt.Device.Labels["owner"] = "green"
				m.Receipt.Device.Name = "moved"
				m.Receipt.Device.Site = "dc2"
			}
			m, proofs, err := environment.AttestCommands(m.Receipt, m.Capture)
			if err != nil {
				t.Fatal(err)
			}
			IndexMember(&m, rebuildSwitch(t.Context(), environment.VerifiedMember{Member: m, Proofs: proofs}), proofs)
			members = append(members, m)
		}
		return domainPublish(t, root, id, at, members...)
	}
	path := publishPair("before", "Down", at, false)
	publishPair("same", "Up", at.Add(time.Second), false)
	publishPair("moved", "Up", at.Add(2*time.Second), true)
	for _, tc := range []struct {
		batch   string
		visible int
	}{{"same", 2}, {"moved", 1}} {
		t.Run(tc.batch, func(t *testing.T) {
			t.Parallel()
			seen, moved := 0, 0
			ctx := (op.Operation{}).WithDeviceAuthorization(testCaller(t, "blue", false), func(module string, d nd.Device) bool {
				seen++
				if d.Labels["owner"] == "green" && d.Site == "dc2" && d.Name == "moved" {
					moved++
				}
				allowed := module == "fabric" && d.Labels["owner"] == "blue"
				// An authorization hook must not mutate another invocation's metadata.
				d.Labels["owner"] = "changed"
				return allowed
			})
			q := InsightRequest{Environment: "lab", Before: evaluationID("before", rules), After: evaluationID(tc.batch, rules)}
			page, err := ReadInsight(ctx, path, "risk.compare", q)
			if err != nil || seen != 4 || moved != 2-tc.visible {
				t.Fatalf("comparison got %d authorization checks (%d moved), %v", seen, moved, err)
			}
			sources := make(map[string]string)
			for _, ref := range page.Evidence {
				sources[ref.ID] = ref.Collection
			}
			resolved, historical := 0, 0
			for _, f := range page.Findings {
				switch f.Transition {
				case "resolved":
					resolved++
				case "incomparable":
					// Only the older authorized peer observations remain visible.
					if f.Verdict != "unknown" || len(f.EvidenceIDs) != 1 || sources[f.EvidenceIDs[0]] != "before" {
						t.Fatalf("unexpected evidence for moved device: %+v", f)
					}
					historical++
				default:
					t.Fatalf("unexpected transition %s", f.Transition)
				}
			}
			if resolved != tc.visible || historical != moved*2 {
				t.Fatalf("resolved=%d, historical=%d", resolved, historical)
			}
		})
	}
}

func TestRiskComparisonRejectsDamagedLastIdentity(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	path := publish(t, root, "old", "Down", at, 3, true)
	publish(t, root, "new", "Up", at.Add(time.Second), 3, true)
	updateScanDB(t, path, `UPDATE private_members SET device_json=json_set(device_json,'$.id','changed')
 WHERE collection_id='new' AND device_key=(SELECT max(device_key) FROM private_members WHERE collection_id='new')`)
	q := InsightRequest{Environment: "lab", Before: evaluationID("old", rules), After: evaluationID("new", rules)}
	p, err := ReadInsight(testCaller(t, "reader", true), path, "risk.compare", q)
	if err != nil || p.Coverage != "missing" || len(p.Findings) != 0 || len(p.Gaps) != 1 || p.Gaps[0].Code != "collection_unavailable" {
		t.Fatalf("comparison accepted damaged member: %v %+v", err, p.Gaps)
	}
}
