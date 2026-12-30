package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

func TestWorkflowPinnedAndProjected(t *testing.T) {
	t.Parallel()
	path := taskFixture(t)
	ctx := testCaller(t, "reader", true)
	for _, tc := range []WorkflowRequest{
		{Task: "locate", Target: "10.10.100.22"},
		{Task: "path", Source: "10.10.100.21", Target: "10.10.100.22"},
		{Task: "impact", Target: "198.51.100.11"},
		{Task: "peers"}, {Task: "gateway"}, {Task: "status"},
	} {
		tc.Environment = "lab"
		tc.Region = "dc1"
		tc.Limit = 1
		first, err := ReadWorkflow(ctx, path, tc)
		if err != nil || first.Collection != "batch" || first.Scope.Devices != 1 || first.Scope.Selection != "latest_authorized" || first.Verification.Service != "not_verified" || first.Choose != "" {
			t.Fatalf("%s: %+v %v", tc.Task, first, err)
		}
		raw, err := json.Marshal(first.Document("test", true))
		if err != nil || !bytes.Contains(raw, []byte(term.OperationSchema)) || bytes.Contains(raw, []byte("DC1-LEF")) || bytes.Contains(raw, []byte("5254.")) {
			t.Fatalf("projection %s %s %v", tc.Task, raw, err)
		}
		if tc.Task == "locate" {
			if first.Scope.Target == "" || len(first.Rows) != 1 {
				t.Fatalf("missing target %+v", first)
			}
			byRef, err := ReadWorkflow(ctx, path, WorkflowRequest{Task: "locate", Environment: "lab", Collection: first.Collection, TargetID: first.Scope.Target})
			if err != nil || len(byRef.Rows) == 0 || byRef.Rows[0].IP != first.Rows[0].IP {
				t.Fatalf("target lost %+v %v", byRef, err)
			}
		}
		if (tc.Task == "impact" || tc.Task == "path") && first.Status() == "ok" {
			t.Fatalf("missing intent accepted %+v", first)
		}
		if first.NextCursor != "" {
			tc.Collection, tc.Cursor = first.Collection, first.NextCursor
			next, err := ReadWorkflow(ctx, path, tc)
			if err != nil || first.Confirmed != next.Confirmed || next.NextCursor == tc.Cursor {
				t.Fatalf("continuation %s %+v %v", tc.Task, next, err)
			}
			if _, err := ReadWorkflow(testCaller(t, "other", true), path, tc); !errors.Is(err, op.ErrArguments) {
				t.Errorf("other caller accepted cursor %v", err)
			}
		}
	}
}

func TestWorkflowRejectsWrongScopeAndNoImplicitAccess(t *testing.T) {
	t.Parallel()
	path := taskFixture(t)
	q := WorkflowRequest{Environment: "lab", Task: "locate", Target: "10.10.100.22"}
	if _, err := ReadWorkflow(testCaller(t, "reader", false), path, q); !errors.Is(err, op.ErrDenied) {
		t.Fatal(err)
	}
	ctx := testCaller(t, "reader", true)
	denied := (op.Operation{}).WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	w, err := ReadWorkflow(denied, path, q)
	if err != nil || len(w.Rows) != 0 || w.Collection != "" || w.Status() != "partial" {
		t.Fatalf("invisible batch %+v %v", w, err)
	}
	q.Region = "other"
	w, err = ReadWorkflow(ctx, path, q)
	if err != nil || w.Status() != "partial" || len(w.Rows) != 0 {
		t.Fatalf("widened scope %+v %v", w, err)
	}
	q.Region = ""
	q.Collection = "missing"
	w, err = ReadWorkflow(ctx, path, q)
	if err != nil || w.Status() != "partial" || w.Collection != "missing" || w.Scope.Devices != 0 {
		t.Fatalf("fallback %+v %v", w, err)
	}
	for _, bad := range []WorkflowRequest{{Task: "status", Source: "a"}, {Task: "impact", TargetID: "id"}, {Task: "locate", Target: "x", TargetID: "x", Collection: "batch"}, {Task: "path", Target: "10.10.100.22"}, {Task: "status", Previous: "batch", Collection: "batch"}, {Task: "status", Cursor: "1.x"}, {Task: "collect"}} {
		bad.Environment = "lab"
		if _, err := ReadWorkflow(ctx, path, bad); !errors.Is(err, op.ErrArguments) {
			t.Errorf("accepted %+v: %v", bad, err)
		}
	}
}

func TestWorkflowWholeScopeAndRecompute(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	path := publish(t, root, "old", "Down", at, 12, true)
	publish(t, root, "new", "Up", at.Add(time.Second), 1, true)
	ctx := testCaller(t, "operator", false)
	w, err := ReadWorkflow(ctx, path, WorkflowRequest{Task: "status", Environment: "lab", Collection: "old", Limit: 1})
	if err != nil || w.Confirmed < 12 || len(w.Findings) != 1 || w.RefreshTargets != 12 || w.Status() != "findings" {
		t.Fatalf("truncated selection %+v %v", w, err)
	}
	previews := 0
	for _, a := range w.Actions {
		if a.Operation == "fabric.refresh.one" {
			t.Fatal("implicit collection")
		}
		if a.Operation == "fabric.collect.preview" {
			previews++
			dims, _ := a.Arguments["dimension"].([]string)
			if len(dims) < 2 || dims[0] != "configuration" || slices.Contains(dims, "nve_peers") {
				t.Fatal(dims)
			}
		}
	}
	if previews != 8 || w.RefreshCursor == "" {
		t.Fatal(previews)
	}
	more := WorkflowRequest{Task: "status", Environment: "lab", Collection: "old", Limit: 1, RefreshCursor: w.RefreshCursor}
	second, err := ReadWorkflow(ctx, path, more)
	if err != nil || second.RefreshCursor != "" || second.RefreshTargets != 12 {
		t.Fatalf("refresh continuation %+v %v", second, err)
	}
	for _, a := range second.Actions {
		if a.Operation == "fabric.collect.preview" {
			previews++
		}
	}
	if previews != 12 {
		t.Fatal("missing preview", previews)
	}
	if _, err := ReadWorkflow(testCaller(t, "different", false), path, more); !errors.Is(err, op.ErrArguments) {
		t.Fatalf("reused refresh cursor %v", err)
	}
	latest, err := ReadWorkflow(ctx, path, WorkflowRequest{Task: "status", Environment: "lab"})
	if err != nil || latest.Collection != "new" || latest.Scope.Devices != 1 || latest.Status() == "ok" || !slices.ContainsFunc(latest.Gaps, func(g Gap) bool { return g.Code == "narrower_collection" && g.Reason == "old" }) {
		t.Fatalf("point refresh hid the wider batch: %+v %v", latest, err)
	}
	w, err = ReadWorkflow(ctx, path, WorkflowRequest{Task: "status", Environment: "lab", Collection: "new", Previous: "old"})
	if err != nil || w.Verification.Comparison != "incomparable" || w.Status() == "ok" {
		t.Fatal(w, err)
	}
	dir := t.TempDir()
	_, err = ReadWorkflow(ctx, dir+"/missing.sqlite", WorkflowRequest{Task: "status", Environment: "lab"})
	if files, e := os.ReadDir(dir); err != nil || e != nil || len(files) > 0 {
		t.Fatal("not read only", err, e, files)
	}
}

func TestWorkflowClarifyDomain(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	var ms []environment.Member
	for i := 1; i <= 2; i++ {
		cfg := fmt.Sprintf("hostname DC1-LEF%02d\ninterface nve1\nvlan 100\n  vn-segment %d\ninterface Vlan100\n  vrf member PROD\n", i, i+10100)
		ms = append(ms, domainMember(t, i, at, domainTable{device.DimConfig, cfg}, domainTable{device.DimMACIPs, domainRead(t, "macip_new.txt")}))
	}
	path := domainPublish(t, t.TempDir(), "batch", at, ms...)
	ctx := testCaller(t, "reader", true)
	q := WorkflowRequest{Task: "locate", Target: "10.10.100.22", Environment: "lab"}
	w, err := ReadWorkflow(ctx, path, q)
	if err != nil || w.Choose != "target" || len(w.Candidates) != 2 || w.Status() != "needs_review" {
		t.Fatalf("%+v %v", w, err)
	}
	q.Target, q.TargetID, q.Collection = "", w.Candidates[1].ID, w.Collection
	x, err := ReadWorkflow(ctx, path, q)
	if err != nil || x.Choose != "" || x.Scope.VNI != 10102 {
		t.Fatalf("%+v %v", x, err)
	}
	q.Region = "dc1"
	filtered := (op.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d nd.Device) bool { return strings.HasSuffix(d.Name, "01") })
	w, err = ReadWorkflow(filtered, path, q)
	if err != nil || w.Status() != "partial" || len(w.Rows) != 0 || w.Scope.Target != "" {
		t.Fatalf("cross-scope %+v %v", w, err)
	}
}

func TestWorkflowFreshComparableEvidence(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(-time.Minute)
	dir := t.TempDir()
	path := publishTask(t, dir, "first", at)
	publishTask(t, dir, "second", at.Add(time.Second))
	ctx := testCaller(t, "reviewer", true)
	q := WorkflowRequest{Task: "locate", Environment: "lab", Target: "10.10.100.22", Collection: "second", Previous: "first"}
	got, err := ReadWorkflow(ctx, path, q)
	if err != nil || got.Verification.Comparison != "recomputed" || got.Verification.Service != "not_verified" {
		t.Fatalf("forward comparison %v %v %v", got.Verification, got.Gaps, err)
	}
	q.Previous, q.Collection = q.Collection, q.Previous
	got, err = ReadWorkflow(ctx, path, q)
	if err != nil || got.Verification.Comparison != "incomparable" || got.Status() == "ok" {
		t.Fatalf("reversed clocks accepted %v %v %v", got.Verification, got.Gaps, err)
	}
}
