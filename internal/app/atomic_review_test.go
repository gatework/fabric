package app

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestFixedControlPlaneAndRegion(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	now := time.Now().UTC().Truncate(time.Second)
	registerActive(t, path, "intent", "a", reviewedIntent)
	refs, err := References(t.Context(), path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	tables := []domainTable{
		{device.DimConfig, domainRead(t, "leaf.cfg")},
		{device.DimBGP, domainRead(t, "bgp.txt")},
		{device.DimOSPF, domainRead(t, "ospf.txt")},
		{device.DimNVEPeers, domainRead(t, "nve_peers.txt")},
		{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")},
		{device.DimMACs, domainRead(t, "macs.txt")},
		{device.DimPortChannels, domainRead(t, "port_channels.txt")},
		{device.DimInterfaces, domainRead(t, "interfaces.txt")},
	}
	for i, id := range []string{"before", "after"} {
		at := now.Add(time.Duration(i) * time.Millisecond)
		m := domainMember(t, 1, at, tables...)
		BindReferences(&m, refs)
		domainPublish(t, root, id, at, m)
	}
	for _, action := range []string{"bgp.peer", "ospf.neighbor", "interface.inspect", "portchannel.inspect", "capacity.inspect"} {
		page := domainQuery(t, path, action, InsightRequest{Collection: "after"})
		if len(page.Facts) == 0 || len(page.Evidence) == 0 {
			t.Errorf("%s: no evidence: %v", action, page.Gaps)
		}
	}
	q := InsightRequest{Collection: "after", Region: "dc1", Rule: "fabric.regression", Previous: "before"}
	page := domainQuery(t, path, "region.evaluate", q)
	if page.Status() != "ok" || page.Review.Verdict != "pass" {
		t.Fatalf("regression: %+v", page)
	}
	q.Collection, q.Previous = q.Previous, q.Collection
	if page := domainQuery(t, path, "region.evaluate", q); page.Status() != "partial" {
		t.Fatalf("reversed: %+v", page)
	}
	eps := domainQuery(t, path, "object.resolve", InsightRequest{Collection: "before", Kind: "endpoint"})
	if len(eps.Objects) < 2 {
		t.Fatalf("need two endpoints: %+v", eps)
	}
	trace := domainQuery(t, path, "path.trace", InsightRequest{Collection: "before", Source: eps.Objects[0].ID, Target: eps.Objects[1].ID})
	if trace.Review == nil || trace.Review.EvidenceCount == 0 || trace.Status() == "ok" {
		t.Fatalf("path: %+v", trace)
	}
	if err := environment.VerifyHistory(t.Context(), path, "lab"); err != nil {
		t.Fatal(err)
	}
}

func TestRegionalEvaluationCannotInferHiddenPeers(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "lab.sqlite")
	now := time.Now().UTC()
	registerActive(t, path, "intent", "a", reviewedIntent)
	refs, err := References(t.Context(), path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	m := domainMember(t, 1, now, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")})
	BindReferences(&m, refs)
	domainPublish(t, root, "pair", now, m, domainMember(t, 2, now, domainTable{device.DimConfig, "hostname DC1-LEF02\nfeature bgp\n"}))
	ctx := testCaller(t, "viewer", false)
	ctx = (op.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d nd.Device) bool { return d.ID == "leaf-1" })
	page, err := ReadInsight(ctx, path, "region.evaluate", InsightRequest{Environment: "lab", Collection: "pair", Region: "dc1"})
	if err != nil || page.Status() != "partial" || len(page.Evidence) > 0 || len(page.Gaps) != 1 || page.Gaps[0].Code != "complete_region_required" {
		t.Fatalf("subset: %+v %v", page, err)
	}
}

func TestRiskExplainAndTargetedRecheck(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Now().UTC().Add(-time.Minute)
	path := publish(t, root, "before", "Down", now, 2, true)
	publish(t, root, "after", "Up", now.Add(time.Second), 2, true)
	before := domainQuery(t, path, "risk.list", InsightRequest{Collection: "before", Rule: "fabric.nve_peer_down"})
	after := domainQuery(t, path, "risk.list", InsightRequest{Collection: "after", Rule: "fabric.nve_peer_down"})
	if len(before.Findings) != 2 {
		t.Fatal(before)
	}
	item := before.Findings[0]
	p := domainQuery(t, path, "risk.explain", InsightRequest{Collection: "before", Rule: item.Rule, Subject: item.Subject.ID})
	if p.Explanation == nil || p.Explanation.ID != item.Rule || len(p.Findings) != 1 || len(p.Evidence) != 1 {
		t.Fatal(p)
	}
	q := InsightRequest{Before: before.Evaluation, After: after.Evaluation, Subject: item.Subject.ID, Rule: item.Rule}
	p = domainQuery(t, path, "risk.recheck", q)
	if p.Explanation == nil || len(p.Findings) != 1 || p.Findings[0].Transition != "resolved" || len(p.Evidence) != 2 {
		t.Fatalf("target: %+v", p)
	}
	q.Rule = "fabric.ospf_not_full"
	p = domainQuery(t, path, "risk.recheck", q)
	if len(p.Findings) != 0 || p.Status() != "partial" {
		t.Fatalf("mismatch: %+v", p)
	}
}

func TestAllEvidenceGapsAndContinuation(t *testing.T) {
	t.Parallel()
	path := publish(t, t.TempDir(), "batch", "Down", time.Now().UTC(), 3, true)
	ctx := testCaller(t, "viewer", false)
	q := InsightRequest{Environment: "lab", Collection: "batch", Limit: 9}
	p, err := ReadInsight(ctx, path, "diagnose", q)
	if err != nil || p.GapCount <= 8 || !slices.ContainsFunc(p.Actions, func(a NextAction) bool { return a.Operation == "fabric.evidence.gaps" }) {
		t.Fatal(p, err)
	}
	seen := map[string]bool{}
	for {
		page, err := ReadInsight(ctx, path, "evidence.gaps", q)
		if err != nil || page.GapCount != p.GapCount || page.Status() != "partial" || len(page.Gaps) > q.Limit {
			t.Fatal(page, err)
		}
		for _, gap := range page.Gaps {
			key := gap.Subject + "/" + gap.Dimension
			if seen[key] {
				t.Fatalf("repeated %s", key)
			}
			seen[key] = true
		}
		q.Cursor = page.NextCursor
		if q.Cursor == "" {
			break
		}
	}
	if len(seen) != p.GapCount {
		t.Fatal(len(seen), p.GapCount)
	}
}
