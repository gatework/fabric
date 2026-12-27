package operator_test

import (
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	observed "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/operator"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
)

func attestHistory(m environment.Member) environment.Member {
	var commands []cache.CommandReceipt
	for _, o := range m.Capture.Outputs {
		commands = append(commands, cache.CommandReceipt{Command: o.Command, Source: cache.SourceStored, ObservedAt: o.RecordedAt, Digest: o.Digest(), Failure: o.Failure})
	}
	if len(commands) > 0 {
		m.Receipt.Dimensions = []cache.DimensionReceipt{cache.SummarizeCommands("commands", commands)}
	}
	return m
}

func TestPinnedPathRetainsOnlySelectedEvidence(t *testing.T) {
	ctx := t.Context()
	p := filepath.Join(t.TempDir(), "lab.sqlite")
	db, err := environment.OpenWriter(ctx, p, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := device.Device{ID: "sw1", Name: "HISTORICAL-SW", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.8")}
	at := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	rc := cache.Receipt{Device: d, Source: cache.SourceStored, Stored: true}
	o := capture.Output{Command: "show running-config", Raw: `hostname HISTORICAL-SW
interface Ethernet1/1
  switchport
`, RecordedAt: at}
	m := environment.Member{Device: d, Receipt: rc, Capture: capture.Capture{Host: d.Mgmt, DeviceKey: rc.DeviceKey(), Outputs: []capture.Output{o}}}
	save := func(id string, m environment.Member) {
		t.Helper()
		if err := db.Save(ctx, environment.Collection{ID: id, Module: "fabric", Started: at, Finished: at, Devices: []environment.Member{attestHistory(m)}}); err != nil {
			t.Fatal(err)
		}
	}
	save("original", m)
	old := o
	old.RecordedAt = at.Add(-time.Hour)
	m.Capture.Outputs = []capture.Output{old, o}
	save("retried", m)
	m.Capture.Outputs[1].Failure = failure.CodeUnreachable
	save("failed-retry", m)
	m.Capture.Outputs = nil
	m.Receipt.Stored = false
	save("later", m)
	trace := func(path, id string, sel device.Selector) operator.CollectionPath {
		t.Helper()
		res, err := operator.TraceCollection(ctx, operator.TraceCollectionRequest{
			DBPath: path, CollectionID: id, Selector: sel,
			Source: "192.0.2.101", Destination: "192.0.2.102", SrcVRF: "a", DstVRF: "b",
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	retried := trace(p, "retried", device.Selector{})
	if !slices.Equal(retried.Evidence, []string{environment.ObservationID("retried", rc.DeviceKey(), 1)}) || len(retried.Members) != 1 || !retried.Members[0].FirstObservedAt.Equal(at) {
		t.Fatalf("superseded witness used: %+v", retried)
	}
	if failed := trace(p, "failed-retry", device.Selector{}); len(failed.Evidence) != 0 || failed.Status != "partial" {
		t.Fatalf("failed retry reused old witness: %+v", failed)
	}
	got := trace(p, "original", device.Selector{})
	expected := environment.ObservationID("original", rc.DeviceKey(), 0)
	if got.Status != "partial" || !slices.Contains(got.Evidence, expected) || len(got.Issues) == 0 || len(got.Members) != 1 || got.Members[0].Management != d.Mgmt.String() || !got.Members[0].ObservedAt.Equal(at) {
		t.Fatalf("original: %+v", got)
	}
	if len(trace(p, "later", device.Selector{}).Evidence) != 0 {
		t.Fatal("later run reused old evidence")
	}
	sel, err := device.ParseSelector("site=elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	if len(trace(p, "original", sel).Members) != 0 {
		t.Fatal("selection ignored")
	}
	pub := filepath.Join(t.TempDir(), "lab.sqlite")
	if err := environment.Export(ctx, p, pub, false); err != nil {
		t.Fatal(err)
	}
	if got = trace(pub, "original", device.Selector{}); got.Status != "partial" || !slices.Contains(got.Issues, evidence.CollectionGap{Code: "private_evidence_unavailable"}) {
		t.Fatalf("public export: %+v", got)
	}
	if _, err := operator.TraceCollection(ctx, operator.TraceCollectionRequest{DBPath: p, CollectionID: "unknown", Source: "a", Destination: "b"}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown collection: %v", err)
	}
}

func TestHistoricalPathRequiresPinnedTopology(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "lab.sqlite")
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	f := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 6, Networks: 4, LocalHosts: 5, RemoteHosts: 20})
	trace := func(id string, peerDown bool) operator.CollectionPath {
		t.Helper()
		col := environment.Collection{ID: id, Module: "fabric", Started: at, Finished: at}
		for _, sw := range f.Intent.Regions[0].Switches {
			d := device.Device{ID: sw.Name, Name: sw.Name, Mgmt: sw.Mgmt.Addr, Platform: nxos.Platform}
			rc := cache.Receipt{Device: d, Source: cache.SourceStored, Stored: true}
			c := capture.Capture{Host: d.Mgmt, DeviceKey: rc.DeviceKey()}
			for _, p := range nxos.Probes() {
				body, ok := f.Outputs[d.Mgmt][p.Command]
				if !ok {
					continue
				}
				if peerDown && p.Dimension == observed.DimNVEPeers {
					body = strings.ReplaceAll(body, " Up ", " Down ")
				}
				c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: body, RecordedAt: at})
			}
			col.Devices = append(col.Devices, attestHistory(environment.Member{Device: d, Receipt: rc, Capture: c}))
		}
		if err := db.Save(ctx, col); err != nil {
			t.Fatal(err)
		}
		r, err := operator.TraceCollection(ctx, operator.TraceCollectionRequest{
			DBPath: path, CollectionID: id, Source: "10.0.10.2", Destination: "10.0.10.6",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(r.Issues, evidence.CollectionGap{Code: "topology_unavailable"}) {
			t.Fatalf("missing historical topology gap: %v, hops %v", r.Issues, r.Trace.Hops)
		}
		return r
	}
	got := trace("original", false)
	if got.Status != "partial" || got.Trace.Verdict != operator.PathVerdictUnknown || got.Trace.Break != nil || len(got.Trace.Spines) != 0 || len(got.SourceCandidates.Attached) == 0 {
		t.Fatalf("unverified path: %+v", got.Trace)
	}
	got = trace("broken", true)
	if got.Status != "findings" || got.Trace.Verdict != operator.PathVerdictFail || got.Trace.Break == nil || got.Trace.Break.Verdict != operator.PathVerdictFail {
		t.Fatalf("confirmed failure masked by incomplete topology: %+v", got.Trace)
	}
}

func TestCollectionSelectionInputs(t *testing.T) {
	t.Parallel()
	found := 0
	for _, op := range operator.OperationsForEnvironment("lab", t.TempDir()) {
		if op.ID != "fabric.collect" && op.ID != "fabric.collect.preview" {
			continue
		}
		fields := op.InputSchema["properties"].(map[string]any)
		for _, key := range []string{"select", "exclude", "all", "dimension"} {
			if _, ok := fields[key]; !ok {
				t.Errorf("%s missing %q", op.ID, key)
			}
		}
		dims, _ := fields["dimension"].(map[string]any)
		if dims["type"] != "array" || dims["items"] == nil {
			t.Fatalf("missing structured dimension schema %v", dims)
		}
		found++
	}
	if found != 2 {
		t.Fatalf("found %d collection operations", found)
	}
}
