package app

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
)

func TestAtomicRuleCoverageParity(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	path := domainPublish(t, t.TempDir(), "first", now, domainMember(t, 1, now, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")}))
	for _, action := range []string{"risk.list", "risk.evaluate", "diagnose"} {
		page := domainQuery(t, path, action, InsightRequest{Collection: "first", Rule: "fabric.baseline_drift"})
		if page.Status() != "partial" || !slices.ContainsFunc(page.Gaps, func(g Gap) bool { return g.Code == "regional_evidence_required" }) {
			t.Errorf("%s missing baseline reported %s, gaps=%+v", action, page.Status(), page.Gaps)
		}
	}
}

func TestObjectLookupKeepsAmbiguityOnEveryPage(t *testing.T) {
	t.Parallel()
	path := publish(t, t.TempDir(), "first", "Down", time.Now().UTC(), 2, true)
	ctx := testCaller(t, "viewer", true)
	q := InsightRequest{Environment: "lab", Collection: "first", IP: "192.0.2.20", Limit: 1}
	for i := range 2 {
		p, err := ReadInsight(ctx, path, "object.resolve", q)
		if err != nil || len(p.Objects) != 1 || !slices.ContainsFunc(p.Gaps, func(g Gap) bool { return g.Code == "ambiguous_object" }) {
			t.Errorf("page %d missing ambiguity, gaps=%d: %v", i, p.GapCount, err)
		}
		if (p.NextCursor == "") != (i == 1) {
			t.Fatal("wrong end of results")
		}
		q.Cursor = p.NextCursor
	}
}
