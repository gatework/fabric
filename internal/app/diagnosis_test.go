package app

import (
	"errors"
	"testing"
	"time"

	op "github.com/gatework/netops/v2/operator"
)

func TestDiagnoseSingleRuleAndResolve(t *testing.T) {
	t.Parallel()
	path := publish(t, t.TempDir(), "first", "Down", time.Now().UTC().Add(-time.Minute), 2, true)
	ctx := testCaller(t, "reader", false)
	q := InsightRequest{Collection: "first", Environment: "lab", Rule: "fabric.nve_peer_down"}
	result, err := ReadInsight(ctx, path, "diagnose", q)
	if err != nil || result.Diagnosis == nil || result.Diagnosis.Confirmed != 2 || result.GapCount != 0 || len(result.Actions) == 0 {
		t.Fatalf("rule coverage: %+v %v", result, err)
	}
	q.Rule = "not_a_rule"
	if _, err := ReadInsight(ctx, path, "risk.evaluate", q); !errors.Is(err, op.ErrArguments) {
		t.Fatal(err)
	}
	q.Rule = ""
	q.IP = "192.0.2.20"
	if _, err := ReadInsight(ctx, path, "object.resolve", q); !errors.Is(err, op.ErrDenied) {
		t.Fatal(err)
	}
	result, err = ReadInsight(testCaller(t, "reader", true), path, "object.resolve", q)
	if err != nil || len(result.Objects) != 2 || result.Coverage != "partial" {
		t.Fatal(result, err)
	}
	q.IP = ""
	q.Fields = []string{"up"}
	if page, err := ReadInsight(ctx, path, "fact.list", q); err != nil || len(page.Facts) != 4 {
		t.Fatal(page, err)
	}
}
