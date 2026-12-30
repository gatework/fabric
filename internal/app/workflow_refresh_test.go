package app

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func refreshMember(t *testing.T, at time.Time, mac bool) environment.Member {
	t.Helper()
	tables := []domainTable{
		{device.DimConfig, domainRead(t, "leaf.cfg")},
		{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")},
		{device.DimL2Routes, domainRead(t, "l2routes.txt")},
		{device.DimMACIPs, domainRead(t, "macip_new.txt")},
		{device.DimVPC, domainRead(t, "vpc.txt")},
		{device.DimPortChannels, domainRead(t, "port_channels.txt")},
	}
	if mac {
		tables = append(tables, domainTable{device.DimMACs, domainRead(t, "macs.txt")})
	}
	return domainMember(t, 1, at, tables...)
}

func TestWorkflowRefreshOriginalRequest(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "reader", true)
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}}
	dir := layout.DatabaseTarget("lab")
	at := time.Now().UTC().Add(-5 * time.Minute)
	m := refreshMember(t, at, false)
	path := domainPublish(t, dir, "missing", at, m)
	q := WorkflowRequest{Environment: "lab", Task: "locate", Target: "10.10.100.22", Collection: "missing"}
	w, err := ReadWorkflow(ctx, path, q)
	if err != nil || w.RefreshTargets != 1 || w.Status() != "partial" {
		t.Fatalf("missing MAC %v %v", w.Gaps, err)
	}
	var single, full bool
	for _, a := range w.Actions {
		switch a.Operation {
		case "fabric.workflow.refresh.preview":
			full = a.Arguments["context_ref"] == w.ContextRef && w.ContextRef != ""
		case "fabric.collect.preview":
			dims, _ := a.Arguments["dimension"].([]string)
			single = slices.Equal(dims, []string{"configuration", "macs"})
		}
	}
	if !full || !single {
		t.Fatal("need both previews", w.Actions)
	}
	ref := WorkflowRequest{Environment: "lab", ContextRef: w.ContextRef}
	p, err := RefreshWorkflow(ctx, path, layout, ref, "", nil)
	if err != nil || p.TargetCount != 1 || len(p.Dimensions) != len(LocateDimensions()) || p.Digest == "" || p.Workflow != nil {
		t.Fatalf("preview %+v %v", p, err)
	}
	calls := 0
	collect := func(ctx context.Context, selectors, dims []string) error {
		calls++
		if !slices.Equal(selectors, []string{"ip=198.51.100.11"}) || !slices.Equal(dims, p.Dimensions) {
			t.Fatal("scope", selectors, dims)
		}
		drift := m.Device.Clone()
		drift.Site = "different"
		if !errors.Is(collection.ValidateTargets(ctx, []nd.Device{drift}), op.ErrDenied) {
			t.Fatal("site changed")
		}
		if err := collection.ValidateTargets(ctx, []nd.Device{m.Device}); err != nil {
			return err
		}
		when := time.Now().UTC()
		fresh := refreshMember(t, when, true) //nolint:contextcheck // Fixture parsing uses testing.T.Context. Only publication inherits the collector's observer.
		if err := environment.Publish(ctx, dir, "lab", environment.Collection{ID: "after", Module: "fabric", Started: when, Finished: when, Devices: []environment.Member{fresh}}); err != nil {
			return err
		}
		// A different invocation publishes a newer partial collection.
		domainPublish(t, dir, "concurrent", time.Now().UTC(), m) //nolint:contextcheck // This independent publication must not notify the collector’s commit observer.
		return nil
	}
	if _, err := RefreshWorkflow(ctx, path, layout, q, "wrong", collect); !errors.Is(err, op.ErrDenied) {
		t.Fatal("invalid digest", err)
	}
	if _, err := RefreshWorkflow(testCaller(t, "other", true), path, layout, q, p.Digest, collect); !errors.Is(err, op.ErrDenied) {
		t.Fatal("caller changed", err)
	}
	reduced := (op.Operation{}).WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	if _, err := RefreshWorkflow(reduced, path, layout, q, p.Digest, collect); !errors.Is(err, op.ErrDenied) {
		t.Fatal("removed device", err)
	}
	if calls != 0 {
		t.Fatal("invalid request reached collector")
	}
	after, err := RefreshWorkflow(ctx, path, layout, WorkflowRequest{Environment: "lab", ContextRef: p.ContextRef}, p.Digest, collect)
	if err != nil || calls != 1 || after.Collection != "after" || after.Workflow == nil {
		t.Fatalf("recheck %+v %v", after, err)
	}
	result := after.Workflow
	if result.Collection != "after" || result.Status() != "ok" || result.Review.Verdict != "observed" || result.Verification.Comparison != "incomparable" || result.Verification.ComparisonReason != "previous_incomplete" || result.Verification.Service != "not_verified" {
		t.Fatalf("current vs missing %v %v %v", result.Verification, result.Gaps, result.Review)
	}
}

func TestWorkflowRefreshRejectsIncompletePublications(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "reader", false)
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}}
	root := layout.DatabaseTarget("lab")
	at := time.Now().UTC().Add(-time.Minute)
	path := publish(t, root, "old", "Down", at, 2, true)
	q := WorkflowRequest{Environment: "lab", Task: "status", Collection: "old"}
	p, err := RefreshWorkflow(ctx, path, layout, q, "", nil)
	if err != nil || p.TargetCount != 2 {
		t.Fatal(p, err)
	}
	one := (op.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d nd.Device) bool { return d.ID == "leaf-0" })
	if _, err = RefreshWorkflow(one, path, layout, q, p.Digest, nil); !errors.Is(err, op.ErrDenied) {
		t.Fatal("narrowed", err)
	}
	publish(t, root, "one", "Up", at, 1, true)
	for _, ids := range [][]string{nil, {"one"}, {"one", "two"}, {"old"}} {
		result, err := RefreshWorkflow(ctx, path, layout, q, p.Digest, func(ctx context.Context, s, d []string) error {
			for _, id := range ids {
				evidence.Published(ctx, "fabric", "collection_id", id)
			}
			return nil
		})
		if err != nil || result.Status() != "partial" || result.Workflow != nil || result.Issue == "" {
			t.Fatal(ids, result, err)
		}
	}
}

func TestWorkflowMaintenanceChangeBoundary(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "reader", true)
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}}
	root := layout.DatabaseTarget("lab")
	path := filepath.Join(root, "lab.sqlite")
	at := time.Now().UTC().Add(-5 * time.Minute)
	registerActive(t, path, "intent", "v1", reviewedIntent)
	refs, err := References(ctx, path, "lab", true)
	if err != nil {
		t.Fatal(err)
	}
	makeMember := func(at time.Time) environment.Member {
		m := domainMember(t, 1, at,
			domainTable{device.DimConfig, domainRead(t, "leaf.cfg")},
			domainTable{device.DimNVEVNIs, domainRead(t, "nve_vni.txt")},
			domainTable{device.DimBGP, domainRead(t, "bgp.txt")},
			domainTable{device.DimNVEPeers, domainRead(t, "nve_peers.txt")},
			domainTable{device.DimOSPF, domainRead(t, "ospf.txt")},
			domainTable{device.DimVPC, domainRead(t, "vpc.txt")},
			domainTable{device.DimInterfaces, domainRead(t, "interfaces.txt")},
			domainTable{device.DimPortChannels, domainRead(t, "port_channels.txt")},
			domainTable{device.DimMACs, strings.Split(domainRead(t, "macs.txt"), "*  100")[0]},
			domainTable{device.DimL2Routes, domainRead(t, "l2routes.txt")},
			domainTable{device.DimMACIPs, domainRead(t, "macip_new.txt")},
			domainTable{device.DimCDP, "Device ID:ManagementSwitch\nInterface: mgmt0, Port ID (outgoing port): Ethernet1/1\n"})
		BindReferences(&m, refs)
		return m
	}
	m := makeMember(at)
	domainPublish(t, root, "before", at, m)
	q := WorkflowRequest{Environment: "lab", Task: "impact", Target: "198.51.100.11"}
	inspect := func(want, reason string, targets int) WorkflowResult {
		t.Helper()
		if err := q.BindBoundaries(ctx, layout); err != nil {
			t.Fatal(err)
		}
		w, err := ReadWorkflow(ctx, path, q)
		if err != nil || w.Review == nil || w.Review.CurrentCode != want || w.Review.SampledCode != "ready" || w.RefreshTargets != targets || reason != "" && (w.Status() == "ok" || !slices.ContainsFunc(w.Gaps, func(g Gap) bool { return g.Code == reason })) {
			t.Fatalf("%s %v %v %v", reason, w.Review, w.Gaps, err)
		}
		return w
	}
	before := inspect("ready", "", 0)
	q = WorkflowRequest{Environment: "lab", ContextRef: before.ContextRef}
	record := func(d nd.Device, end time.Time) {
		t.Helper()
		if err := RecordChange(ctx, layout, "lab", "attempt", []nd.Device{d}, end, nil); err != nil {
			t.Fatal(err)
		}
	}
	other := m.Device.Clone()
	other.ID = "other"
	record(other, time.Time{})
	inspect("ready", "", 0)
	record(m.Device, time.Time{})
	// The request still has the pre-write binding. The decision must reopen it.
	raced, err := ReadWorkflow(ctx, path, q)
	if err != nil || raced.Review == nil || raced.Review.CurrentCode != "unknown" {
		t.Fatal("stale binding", raced.Review, err)
	}
	inspect("unknown", "change_pending", 0)
	if _, err := RefreshWorkflow(ctx, path, layout, q, "", nil); !errors.Is(err, op.ErrDenied) {
		t.Fatal("pending refresh", err)
	}
	record(m.Device, at)
	inspect("unknown", "change_invalidated", 1)
	later := at.Add(time.Minute)
	domainPublish(t, root, "after", later, makeMember(later))
	q = WorkflowRequest{Environment: "lab", Task: "impact", Target: "198.51.100.11"}
	inspect("ready", "", 0)
}

func TestWorkflowUnconfirmedPathRefresh(t *testing.T) {
	t.Parallel()
	ctx := testCaller(t, "reader", true)
	at := time.Now().UTC().Add(-time.Minute)
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}}
	root := layout.DatabaseTarget("lab")
	m := refreshMember(t, at, false)
	other := domainMember(t, 2, at, domainTable{device.DimConfig, "hostname DC1-LEF02\n"})
	other.Device.Site = "dc2"
	other.Receipt.Device.Site = "dc2"
	path := domainPublish(t, root, "missing", at, m, other)
	for _, side := range []string{"source", "target"} {
		q := WorkflowRequest{Task: "path", Environment: "lab", Collection: "missing", Source: "10.10.100.22", Target: "10.10.100.250"}
		if side == "source" {
			q.Source, q.Target = q.Target, q.Source
		}
		w, err := ReadWorkflow(ctx, path, q)
		if err != nil || w.Choose != side || len(w.Candidates) != 0 || w.RefreshTargets != 1 || w.Scope.Region != "dc1" || w.ContextRef == "" {
			t.Fatalf("side %s %v %v %v %v", side, w.Choose, w.Gaps, w.Scope, err)
		}
		ref := WorkflowRequest{Environment: "lab", ContextRef: w.ContextRef}
		p, err := RefreshWorkflow(ctx, path, layout, ref, "", nil)
		if err != nil || p.TargetCount != 1 {
			t.Fatalf("preview %v %v", p, err)
		}
		denied := (op.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d nd.Device) bool { return d.Site == "dc2" })
		if _, err = RefreshWorkflow(denied, path, layout, ref, p.Digest, nil); !errors.Is(err, op.ErrDenied) && !errors.Is(err, op.ErrArguments) {
			t.Fatalf("lost scope %v", err)
		}
	}
	missing := WorkflowRequest{Task: "path", Environment: "lab", Collection: "missing", Source: "10.10.100.249", Target: "10.10.100.250"}
	w, err := ReadWorkflow(ctx, path, missing)
	if err != nil || w.RefreshTargets != 0 || w.ContextRef != "" {
		t.Fatal("unexpected expansion", w.Scope, err)
	}
}

func TestWorkflowPreviouslyUnseenOperand(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	ctx := testCaller(t, "reader", true)
	m := domainMember(t, 1, at, domainTable{device.DimConfig, domainRead(t, "leaf.cfg")})
	path := domainPublish(t, root, "before", at, m)
	publishTask(t, root, "after", at.Add(30*time.Second))
	result, err := ReadWorkflow(ctx, path, WorkflowRequest{Environment: "lab", Task: "locate", Collection: "after", Previous: "before", Target: "10.10.100.22"})
	if err != nil || result.Status() != "ok" || result.Review == nil || result.Review.Verdict != "observed" || result.Verification.Comparison != "incomparable" || result.Verification.ComparisonReason != "previous_incomplete" {
		t.Fatalf("unseen operand: %v %+v %v", result.Verification, result.Gaps, err)
	}
}
