package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

func testCaller(tb testing.TB, actor string, plain bool) context.Context {
	tb.Helper()
	c, err := op.ScopeCaller(op.Caller{Environment: "lab", Actor: actor, PolicyDigest: "v1", Fields: map[string]bool{"ip": plain}}, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	return op.WithCaller(tb.Context(), c)
}

func member(tb testing.TB, i int, state string, now time.Time, index bool) environment.Member {
	tb.Helper()
	d := nd.Device{ID: fmt.Sprintf("leaf-%d", i), Name: "SECRET-HOST", Site: "dc1", Mgmt: netip.AddrFrom4([4]byte{10, 1, byte(i / 250), byte(i%250 + 1)}), Platform: nxos.Platform}
	command, err := (nxos.Profile{}).Command(device.DimNVEPeers)
	if err != nil {
		tb.Fatal(err)
	}
	raw := "Interface Peer-IP State\nnve1 192.0.2.20 " + state + "\nnve1 192.0.2.21 Up\n"
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: command, Raw: raw, RecordedAt: now, Identity: cache.IdentityMatched, CollectionID: "physical"}}}
	rc := ops.Receipt(d, ops.CommandSet{device.DimNVEPeers: {command}}, []evidence.Dimension{device.DimNVEPeers}, c, cache.SourceCollected, nil)
	rc.Stored = true
	m, p, err := environment.AttestCommands(rc, c)
	if err != nil {
		tb.Fatal(err)
	}
	if index {
		IndexMember(&m, rebuildSwitch(tb.Context(), environment.VerifiedMember{Member: m, Proofs: p}), p)
	}
	return m
}

func publish(tb testing.TB, root, id, state string, at time.Time, n int, index bool) string {
	tb.Helper()
	collection := environment.Collection{ID: id, Module: "fabric", Started: at, Finished: at}
	for i := range n {
		collection.Devices = append(collection.Devices, member(tb, i, state, at, index))
	}
	if err := environment.Publish(tb.Context(), root, "lab", collection); err != nil {
		tb.Fatal(err)
	}
	return filepath.Join(root, "lab.sqlite")
}

func TestAtomicReplay(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Add(-time.Minute)
	root := t.TempDir()
	path := publish(t, root, "first", "Down", now, 2, true)
	ctx := testCaller(t, "owner", false)
	read := func(ctx context.Context, action string, q InsightRequest) Insight {
		t.Helper()
		page, err := ReadInsight(ctx, path, action, q)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	q := InsightRequest{Environment: "lab", Collection: "first", Limit: 1}
	p := read(ctx, "nve.peer", q)
	if len(p.Facts) != 1 || p.NextCursor == "" || p.Coverage != "complete" || len(p.Evidence) != 1 || p.Facts[0].Value != false {
		t.Fatalf("page %+v", p)
	}
	for _, act := range []string{"risk.evaluate", "risk.list", "object.resolve", "relation.list", "fact.list", "evpn.route", "endpoint.attachments", "segment.inspect", "vpc.inspect", "diagnose"} {
		out := read(ctx, act, q)
		body, _ := json.Marshal(out)
		if strings.Contains(string(body), "192.0.2.") || strings.Contains(string(body), "SECRET") || strings.Contains(string(body), "show ") {
			t.Fatalf("private data in %s", act)
		}
		if act == "risk.list" && (out.Status() != "findings" || out.Coverage != "partial" || len(out.Actions) == 0) {
			t.Fatalf("missing findings: %+v", out)
		}
	}
	granted := read(testCaller(t, "owner", true), "nve.peer", q)
	if granted.Facts[0].Subject.Name != "192.0.2.20" || granted.Facts[0].Subject.ID == p.Facts[0].Subject.ID {
		t.Fatalf("field grant or ID isolation: %+v", granted)
	}
	q.Subject = p.Facts[0].Subject.ID
	if scoped := read(ctx, "fact.list", q); len(scoped.Facts) != 1 || scoped.Facts[0].Subject.ID != q.Subject {
		t.Fatal(scoped)
	}
	if other := read(testCaller(t, "other", false), "fact.list", q); other.Coverage != "missing" {
		t.Fatal("cross-actor reuse")
	}
	q.Subject = ""
	q.Evidence = p.Evidence[0].ID
	if proof := read(ctx, "evidence.explain", q); len(proof.Evidence) != 1 || proof.Evidence[0].ObservedAt != now.Format(time.RFC3339Nano) {
		t.Fatal(proof)
	}
	q.Evidence = ""
	q.Cursor = p.NextCursor
	if next := read(ctx, "nve.peer", q); len(next.Facts) != 1 || next.Facts[0].ID == p.Facts[0].ID {
		t.Fatal("page repeated")
	}
	for _, act := range []string{"risk.list", "fact.list"} {
		if _, err := ReadInsight(ctx, path, act, q); !errors.Is(err, op.ErrArguments) {
			t.Fatal("cursor accepted on different operation", err)
		}
	}
	ctx = (op.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d nd.Device) bool { return d.ID == "leaf-1" })
	if _, err := ReadInsight(ctx, path, "nve.peer", q); !errors.Is(err, op.ErrArguments) {
		t.Fatal("cursor accepted after restriction", err)
	}
	q.Cursor = ""
	q.Limit = 20
	if scoped := read(ctx, "nve.peer", q); len(scoped.Facts) != 2 {
		t.Fatal("unscoped facts", scoped)
	}
}

func TestScanAndCompare(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Add(-2 * time.Minute)
	root := t.TempDir()
	path := publish(t, root, "first", "Down", now, 1, false)
	publish(t, root, "second", "Up", now.Add(time.Minute), 1, true)
	ctx := testCaller(t, "owner", false)
	q := InsightRequest{Environment: "lab", Collection: "first"}
	if out, err := ReadInsight(ctx, path, "risk.list", q); err != nil || out.Coverage != "missing" {
		t.Fatal(out, err)
	}
	a, err := ScanRisk(ctx, path, "lab", "", true)
	if err != nil || a.Collection != "first" || a.Failures != 1 {
		t.Fatal(a, err)
	}
	b, err := ScanRisk(ctx, path, "lab", "", false)
	if err != nil || b.Previous != a.Evaluation || b.Collection != "second" || b.Changes["resolved"] != 1 {
		t.Fatal(b, err)
	}
	if repeated, err := ScanRisk(ctx, path, "lab", "first", false); err != nil || !repeated.Reused || repeated.Evaluation != a.Evaluation {
		t.Fatal(repeated, err)
	}
	ref := environment.CollectionRef{Environment: "lab", Module: "fabric", ID: "first"}
	if rows, err := environment.Outcomes(ctx, path, ref); err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	q = InsightRequest{Environment: "lab", Before: a.Evaluation, After: b.Evaluation}
	page, err := ReadInsight(ctx, path, "risk.compare", q)
	if err != nil || len(page.Findings) != 1 || page.Findings[0].Transition != "resolved" || len(page.Evidence) != 2 {
		t.Fatal(page, err)
	}
	q.Before, q.After = q.After, q.Before
	page, err = ReadInsight(ctx, path, "risk.compare", q)
	if err != nil || page.Coverage != "partial" || len(page.Findings) != 2 || page.Findings[0].Transition != "incomparable" {
		t.Fatal(page, err)
	}
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkIndexedRisk1000(b *testing.B) {
	path := publish(b, b.TempDir(), "load", "Down", time.Now().UTC(), 1000, true)
	q := InsightRequest{Environment: "lab", Collection: "load", Limit: 20}
	ctx := testCaller(b, "owner", false)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		p, err := ReadInsight(ctx, path, "risk.list", q)
		if err != nil || len(p.Findings) != 20 {
			b.Fatal(err)
		}
	}
}

func TestRetentionOwnsProjection(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	root := t.TempDir()
	path := publish(t, root, "old", "Down", now.AddDate(0, 0, -70), 1, true)
	publish(t, root, "recent", "Up", now, 1, true)
	ctx := testCaller(t, "operator", false)
	policy := environment.Retention{FullDays: 7, DailyDays: 30, Modules: []string{"fabric"}}
	if _, err := ScanRisk(ctx, path, "lab", "old", false); err != nil {
		t.Fatal(err)
	}
	preview, err := environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || preview.Candidates != 0 || preview.Held != 1 {
		t.Fatal("open failure lost its source", preview, err)
	}
	if s := scanBatch(t, path, "recent"); s.Recovered != 1 {
		t.Fatal(s)
	}
	preview, err = environment.PreviewHistory(ctx, path, "lab", policy, now)
	if err != nil || preview.Held != 0 || preview.Candidates != 1 {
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
	if err := environment.VerifyHistory(ctx, path, "lab"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old", "recent"} {
		out, err := ReadInsight(ctx, path, "risk.evaluate", InsightRequest{Environment: "lab", Collection: id})
		if err != nil || (id == "old") != (out.Coverage == "missing") {
			t.Fatal(id, out, err)
		}
	}
}

func TestEmptyEvaluationsAndCursorIsolation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Add(-2 * time.Minute)
	root := t.TempDir()
	ctx := testCaller(t, "owner", false)
	path := publish(t, root, "one", "Down", now, 4, true)
	publish(t, root, "two", "Up", now.Add(time.Minute), 4, true)
	q := InsightRequest{Environment: "lab", Before: evaluationID("one", rules), After: evaluationID("two", rules), Limit: 1}
	seen := map[string]bool{}
	for {
		r, err := ReadInsight(ctx, path, "risk.compare", q)
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Transition != "resolved" || seen[r.Findings[0].Subject.ID] {
			t.Fatalf("overlapping or missing transition: %+v %v", r.Findings, err)
		}
		seen[r.Findings[0].Subject.ID] = true
		if r.NextCursor == "" {
			break
		}
		q.Cursor = r.NextCursor
		if _, err := ReadInsight(testCaller(t, "other", false), path, "risk.compare", q); !errors.Is(err, op.ErrArguments) {
			t.Fatal("another actor reused cursor", err)
		}
	}
	if len(seen) != 4 {
		t.Fatal("skipped transition", len(seen))
	}
	d := nd.Device{ID: "leaf-0", Mgmt: netip.MustParseAddr("10.1.0.1"), Site: "dc1", Platform: nxos.Platform}
	m := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable}}
	IndexMember(&m, &device.Switch{Mgmt: d.Mgmt}, nil)
	c := environment.Collection{Module: "fabric", ID: "empty", Started: now.Add(2 * time.Minute), Devices: []environment.Member{m}}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	eval := evaluationID(c.ID, rules)
	r, err := ReadInsight(ctx, path, "risk.evaluate", InsightRequest{Environment: "lab", Collection: c.ID, Evaluation: eval})
	if err != nil || r.Evaluation != eval || len(r.Findings) != 0 || r.Coverage != "partial" {
		t.Fatal(r, err)
	}
	r, err = ReadInsight(ctx, path, "risk.compare", InsightRequest{Environment: "lab", Before: q.Before, After: eval})
	if err != nil || len(r.Findings) != 8 || r.Coverage != "partial" {
		t.Fatal(r, err)
	}
	for _, f := range r.Findings {
		if f.Transition != "incomparable" {
			t.Fatal(f)
		}
	}
}
