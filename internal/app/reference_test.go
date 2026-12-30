package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/maintenance"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

const reviewedBaseline = `schema: 1
default:
  features: [bgp, lldp]
  ntp_servers:
    - {address: 192.0.2.179, vrf: management}
`
const reviewedIntent = `schema: 2
regions:
  - name: dc1
    fabric: {asn: 65001}
    switches:
      - {name: DC1-LEF01, mgmt: 198.51.100.11, role: leaf}
`

func registerActive(t *testing.T, path, kind, version, text string) ReferenceInfo {
	t.Helper()
	ctx := t.Context()
	ref, err := RegisterReference(ctx, path, "lab", kind, version, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ActivateReference(ctx, path, "lab", kind, version, ref.Digest+"0"); err == nil {
		t.Fatal("invalid digest activated")
	}
	got, err := ActivateReference(ctx, path, "lab", kind, version, ref.Digest)
	if err != nil || !got.Active || got.Digest != ref.Digest || got.RegisteredBy == "" {
		t.Fatal(got, err)
	}
	return got
}

func TestReviewedReferencesPinDuringCollection(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	ctx := t.Context()
	now := time.Now().UTC()
	b := registerActive(t, path, "baseline", "r1", reviewedBaseline)
	registerActive(t, path, "intent", "i1", reviewedIntent)
	if _, err := RegisterReference(ctx, path, "lab", "baseline", "r1", []byte(reviewedBaseline)); err == nil {
		t.Fatal("reused version")
	}
	refs, err := References(ctx, path, "lab", true)
	if err != nil || len(refs) != 2 {
		t.Fatal(refs, err)
	}
	m := domainMember(t, 1, now, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")})
	BindReferences(&m, refs)
	registerActive(t, path, "baseline", "r2", "schema: 1\ndefault:\n  features: [bgp]\n")
	domainPublish(t, root, "fixed", now, m)
	q := InsightRequest{Collection: "fixed", Kind: "switch"}
	objects := domainQuery(t, path, "object.resolve", q)
	if len(objects.Objects) != 1 {
		t.Fatal(objects.Gaps)
	}
	q.Kind = ""
	metadata := domainQuery(t, path, "reference.list", q)
	if len(metadata.References) != 2 || metadata.References[0].Digest != b.Digest || metadata.References[0].RegisteredBy != "" {
		t.Fatalf("wrong binding: %+v", metadata)
	}
	q.Subject = objects.Objects[0].ID
	result := domainQuery(t, path, "baseline.evaluate", q)
	if result.Review == nil || result.Review.Verdict != "fail" || result.Status() != "findings" || result.Review.Total != 3 || len(result.Evidence) != 1 {
		t.Fatalf("baseline: %+v", result)
	}
	data, err := json.Marshal(result)
	if err != nil || strings.Contains(string(data), "192.0.2.") || strings.Contains(string(data), "DC1-LEF") {
		t.Fatal("identity in review")
	}
	q.Attribute = "feature.bgp"
	item := domainQuery(t, path, "baseline.explain", q)
	if item.Status() != "ok" || item.Review.Total != 1 {
		t.Fatalf("explain: %+v", item)
	}
	q.Attribute = ""
	drift := domainQuery(t, path, "intent.drift", q)
	if drift.Review == nil || drift.Review.Verdict == "unknown" {
		t.Fatalf("intent: %+v", drift)
	}
	mm := domainQuery(t, path, "maintenance.assess", q)
	if mm.Status() == "ok" {
		t.Fatalf("incomplete maintenance ready: %+v", mm)
	}
	r := domainQuery(t, path, "region.evaluate", InsightRequest{Collection: "fixed", Region: "dc1"})
	if r.Review == nil || r.Review.Total == 0 || r.Status() == "ok" {
		t.Fatalf("region: %+v", r)
	}
}

func TestHistoricalCollectionNeverInheritsActiveReference(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	path := domainPublish(t, t.TempDir(), "past", now, domainMember(t, 1, now, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")}))
	registerActive(t, path, "baseline", "r1", reviewedBaseline)
	q := InsightRequest{Collection: "past", Kind: "switch"}
	p := domainQuery(t, path, "object.resolve", q)
	q.Subject = p.Objects[0].ID
	q.Kind = ""
	for _, action := range []string{"reference.list", "baseline.evaluate", "intent.drift", "maintenance.assess"} {
		got := domainQuery(t, path, action, q)
		if got.Status() != "partial" || len(got.References) != 0 {
			t.Fatalf("%s: %+v", action, got)
		}
	}
}

func TestInventoryWaiterCanCancel(t *testing.T) {
	t.Parallel()
	r := reader{path: t.TempDir()}
	key := inventoryKey{path: r.path}
	blocked := &inventoryRead{done: make(chan struct{})}
	inventoryReads.Store(key, blocked)
	defer inventoryReads.Delete(key)
	defer close(blocked.done)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := r.inventory(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait: %v", err)
	}
}

func TestReferenceRetentionAndImmutability(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := time.Now().UTC()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	ref := registerActive(t, path, "baseline", "rev-1", reviewedBaseline)
	cfg := domainTable{device.DimConfig, domainRead(t, "leaf.cfg")}
	at := now.AddDate(0, 0, -70)
	m := domainMember(t, 1, at, cfg)
	BindReferences(&m, []ReferenceInfo{ref})
	domainPublish(t, root, "old", at, m)
	domainPublish(t, root, "new", now, domainMember(t, 1, now, cfg))
	for _, query := range []string{
		"UPDATE fabric_references SET body='invalid'",
		"DELETE FROM fabric_batch_references",
		"INSERT INTO fabric_batch_references SELECT 'new',kind,version,digest FROM fabric_references",
	} {
		if err := referenceWrite(ctx, path, "lab", func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, query); return err }); err == nil {
			t.Fatalf("accepted %s", query)
		}
	}
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	preview, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || preview.Candidates != 1 {
		t.Fatal(preview, err)
	}
	backup := filepath.Join(root, "private.sqlite")
	if err := environment.BackupDatabase(ctx, path, backup); err != nil {
		t.Fatal(err)
	}
	pruned, err := environment.PruneHistory(ctx, path, "lab", backup, policy, now, preview.Digest)
	if err != nil || pruned.Removed != 1 {
		t.Fatal(pruned, err)
	}
	refs, err := References(ctx, path, "lab", true)
	if err != nil || len(refs) != 1 || refs[0] != ref {
		t.Fatal(refs, err)
	}
}

func TestReviewedBaselineRequiresApplicableScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, profile, intent, action, code string }{
		{"no_leaf_settings", "schema: 1\nroles:\n  spine:\n    features: [bgp]\n", reviewedIntent, "region.evaluate", "baseline_item_not_applicable"},
		{"wrong_role", "schema: 1\ndefault: {features: [bgp]}\n", strings.Replace(reviewedIntent, "role: leaf", "role: spine", 1), "baseline.evaluate", "intent_identity_conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			path := filepath.Join(root, "lab.sqlite")
			registerActive(t, path, "intent", "i", tc.intent)
			registerActive(t, path, "baseline", "b", tc.profile)
			refs, err := References(t.Context(), path, "lab", true)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			m := domainMember(t, 1, now, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")})
			BindReferences(&m, refs)
			domainPublish(t, root, "fixed", now, m)
			q := InsightRequest{Collection: "fixed"}
			if tc.action == "region.evaluate" {
				q.Region, q.Rule = "dc1", "fabric.baseline_drift"
			} else {
				q.Subject = domainQuery(t, path, "object.resolve", InsightRequest{Collection: q.Collection, Kind: "switch"}).Objects[0].ID
			}
			got := domainQuery(t, path, tc.action, q)
			if got.Status() != "partial" || got.Review.Verdict != "unknown" || len(got.Gaps) == 0 || got.Gaps[0].Code != tc.code {
				t.Fatalf("unexpected %s with gaps %+v", got.Status(), got.Gaps)
			}
		})
	}
}

func TestIntentWithoutMulticastProof(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	text := strings.Replace(reviewedIntent, "asn: 65001", "asn: 65001, replication: multicast, suppress_arp: true", 1) + `    networks:
      - {name: web, placement: all, vlan: 100, vni: 10100}
`
	ref := registerActive(t, path, "intent", "mcast", text)
	now := time.Now().UTC()
	cfg := strings.ReplaceAll(domainRead(t, "leaf.cfg"), "    ingress-replication protocol bgp\n", "")
	m := domainMember(t, 1, now, domainTable{device.DimConfig, cfg})
	BindReferences(&m, []ReferenceInfo{ref})
	domainPublish(t, root, "fixed", now, m)
	obj := domainQuery(t, path, "object.resolve", InsightRequest{Collection: "fixed", Kind: "switch"}).Objects[0]
	for _, tc := range []struct {
		action string
		q      InsightRequest
	}{
		{"intent.drift", InsightRequest{Collection: "fixed", Subject: obj.ID}},
		{"region.evaluate", InsightRequest{Collection: "fixed", Region: "dc1", Rule: "fabric.intent_drift"}},
	} {
		p := domainQuery(t, path, tc.action, tc.q)
		if p.Status() != "partial" || len(p.Gaps) == 0 || p.Gaps[0].Code != "intent_prerequisite_unverified" {
			t.Fatalf("%s: %s gaps=%v, steps=%+v", tc.action, p.Status(), p.Gaps, p.Review)
		}
	}
}

func TestNoReadyTakeoverWithSkewedObservations(t *testing.T) {
	t.Parallel()
	r := reader{page: emptyPage("batch")}
	r.page.Review = &ReviewSummary{}
	start := time.Now().UTC().Add(-time.Minute * 10)
	r.runtimeWindow.Add(start)
	r.runtimeWindow.Add(start.Add(5 * time.Minute))
	if r.runtimeWindow.Skewed() {
		t.Fatal("five minute window rejected")
	}
	r.runtimeWindow.Add(start.Add(5*time.Minute + time.Nanosecond))
	if !r.runtimeWindow.Skewed() {
		t.Fatal("skewed samples accepted")
	}
	r.gap(Gap{Code: "runtime_clock_skew"})
	steps := r.maintenanceSteps(maintenance.Report{Verdict: maintenance.VerdictReady})
	if r.page.Review.Verdict != "unknown" || r.page.Review.SampledCode != "ready" || r.page.Review.CurrentCode != "unknown" || steps[2].Item != "takeover" || steps[2].Status != "unknown" {
		t.Fatal(r.page.Review, steps)
	}
}

func TestBaselineFeaturePrivacy(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "reader", false)
	caller, _ := op.CallerFrom(ctx)
	r := reader{caller: caller}
	steps := r.baselineSteps(&device.Switch{Config: &device.Config{}}, baseline.Expectation{Features: []string{"192.0.2.179", "bgp"}})
	if len(steps) != 2 {
		t.Fatal(steps)
	}
	for _, step := range steps {
		if strings.Contains(step.Item, "192.0.2.") || step.Status != "fail" || step.Reason != "missing" {
			t.Fatal(step)
		}
		r.q.Attribute = step.Item
		p := r.baselineSteps(&device.Switch{Config: &device.Config{}}, baseline.Expectation{Features: []string{"192.0.2.179", "bgp"}})
		if len(p) != 1 || p[0].Item != step.Item {
			t.Fatal("cannot explain opaque feature")
		}
	}
}
