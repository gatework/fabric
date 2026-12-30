package app

import (
	"errors"
	"strings"
	"testing"
	"time"

	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestWorkflowContextBindsRequestAndCaller(t *testing.T) {
	t.Parallel()
	path := taskFixture(t)
	ctx := testCaller(t, "owner", true)
	original := WorkflowRequest{Task: "locate", Environment: "lab", Target: "10.10.100.22", Limit: 1}
	w, err := ReadWorkflow(ctx, path, original)
	if err != nil || w.ContextRef == "" || w.ContextExpires == "" || strings.Contains(w.ContextRef, original.Target) {
		t.Fatalf("missing private reference %v", err)
	}
	q := WorkflowRequest{Environment: "lab", ContextRef: w.ContextRef}
	p, err := ReadWorkflow(ctx, path, q)
	if err != nil || p.Scope.Target != w.Scope.Target || p.Collection != w.Collection || p.ContextExpires != w.ContextExpires {
		t.Fatalf("continuation: %v %+v", err, p.Scope)
	}
	for _, bad := range []WorkflowRequest{
		{ContextRef: q.ContextRef, Environment: "lab", Region: "dc1"},
		{ContextRef: q.ContextRef, Environment: "lab", Target: "10.10.100.23"},
		{ContextRef: q.ContextRef, Environment: "lab", Limit: 5},
		{ContextRef: q.ContextRef, Environment: "lab", Cursor: "x", RefreshCursor: "x"},
		{ContextRef: q.ContextRef, Environment: "lab", AccessCursor: "x"},
		{ContextRef: q.ContextRef + "a", Environment: "lab"},
		{ContextRef: q.ContextRef, Environment: "other"},
	} {
		if _, err := ReadWorkflow(ctx, path, bad); err == nil {
			t.Fatal("accepted modified continuation")
		}
	}
	if _, err := ReadWorkflow(testCaller(t, "other", true), path, q); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("actor changed: %v", err)
	}
	if _, err := ReadWorkflow(testCaller(t, "owner", false), path, q); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("fields changed: %v", err)
	}
	c, _ := op.CallerFrom(ctx)
	old := reader{caller: c, now: time.Now().Add(-time.Hour)}
	original.Collection = w.Collection
	if err := p.issueReference(&old, original); err != nil {
		t.Fatal(err)
	}
	q.ContextRef = p.ContextRef
	if _, err := ReadWorkflow(ctx, path, q); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("expired reference: %v", err)
	}
}

func TestWorkflowContinuationRosterAndCoverage(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	now := time.Now().UTC().Add(-time.Minute)
	path := publish(t, root, "old", "Down", now, 3, true)
	at := now.Add(time.Second)
	c := environment.Collection{ID: "new", Module: "fabric", Started: at, Finished: at}
	for i := 1; i <= 3; i++ {
		c.Devices = append(c.Devices, member(t, i, "Down", at, true))
	}
	if err := environment.Publish(t.Context(), root, "lab", c); err != nil {
		t.Fatal(err)
	}
	ctx := testCaller(t, "owner", false)
	w, err := ReadWorkflow(ctx, path, WorkflowRequest{Task: "status", Environment: "lab", Limit: 1})
	if err != nil || w.NextCursor == "" || w.HistoryCandidate != "old" || !hasWorkflowGap(w, "membership_changed") {
		t.Fatalf("equal size roster %v %v", err, w.Gaps)
	}
	q := WorkflowRequest{Environment: "lab", ContextRef: w.ContextRef, Cursor: w.NextCursor}
	next, err := ReadWorkflow(ctx, path, q)
	if err != nil || !hasWorkflowGap(next, "membership_changed") || next.NextCursor == w.NextCursor || next.HistoryCandidate != w.HistoryCandidate {
		t.Fatalf("lost warning on continuation %v %v", err, next.Gaps)
	}
	q.Cursor = ""
	filtered := (op.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d nd.Device) bool { return d.ID != "leaf-2" })
	if _, err := ReadWorkflow(filtered, path, q); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("membership changed, got %v", err)
	}
}

func hasWorkflowGap(w WorkflowResult, code string) bool {
	for _, gap := range w.Gaps {
		if gap.Code == code {
			return true
		}
	}
	return false
}

func TestWorkflowRecheckRequiresNewObservations(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	dir := t.TempDir()
	path := publishTask(t, dir, "original", at)
	ctx := testCaller(t, "reader", true)
	first, err := ReadWorkflow(ctx, path, WorkflowRequest{Task: "locate", Environment: "lab", Target: "10.10.100.22"})
	if err != nil || first.ContextRef == "" {
		t.Fatal("first", err)
	}
	q := WorkflowRequest{ContextRef: first.ContextRef, Environment: "lab", Recheck: true}
	empty, err := ReadWorkflow(ctx, path, q)
	if err != nil || empty.Status() == "ok" || !hasWorkflowGap(empty, "no_new_observation") {
		t.Fatalf("same batch %v %v", err, empty.Gaps)
	}
	publishTask(t, dir, "updated", at.Add(time.Second))
	follow, err := ReadWorkflow(ctx, path, q)
	if err != nil || follow.Collection != "updated" || follow.Verification.Previous != "original" || follow.Verification.Comparison != "recomputed" || follow.Verification.Service != "not_verified" {
		t.Fatalf("recheck %v %+v %v", err, follow.Verification, follow.Gaps)
	}
	q.Recheck = false
	original, err := ReadWorkflow(ctx, path, q)
	if err != nil || original.Collection != "original" {
		t.Fatalf("repeat moved off original %v %v", original.Collection, err)
	}
}
