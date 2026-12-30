package app

import (
	"testing"
	"time"
)

func TestRecoveryRequiresLaterBatch(t *testing.T) {
	t.Parallel()
	start := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	path := publish(t, root, "first", "Down", start, 1, true)
	at := start.Add(time.Second)
	publish(t, root, "middle", "Up", at, 1, true)
	// A later batch can reuse an old device sample. The earlier failure
	// remains in the window before middle and must not stand in for last.
	domainPublish(t, root, "last", at.Add(time.Second), member(t, 0, "Down", start, true))
	q := InsightRequest{Before: evaluationID("first", rules), After: evaluationID("middle", rules)}
	forward := domainQuery(t, path, "risk.compare", q)
	if len(forward.Findings) != 1 || forward.Findings[0].Transition != "resolved" {
		t.Fatalf("valid comparison: %+v", forward.Findings)
	}
	q.Before = evaluationID("last", rules)
	for _, action := range []string{"risk.compare", "risk.recheck"} {
		if action == "risk.recheck" {
			q.Rule, q.Subject = forward.Findings[0].Rule, forward.Findings[0].Subject.ID
		}
		page := domainQuery(t, path, action, q)
		if len(page.Findings) != 1 || page.Coverage != "partial" {
			t.Fatalf("%s: missing blocker: %+v, coverage %q", action, page.Findings, page.Coverage)
		}
		f := page.Findings[0]
		if f.Historical != "resolved" || f.Transition != "incomparable" || f.Reason != "batch_not_newer" {
			t.Fatalf("%s: reversed batch authorized recovery: %+v", action, f)
		}
	}
}
