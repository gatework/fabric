package deploy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
	filelease "github.com/gatework/netops/v2/store/lease"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/deploy"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

func reviewedSave(t *testing.T) evidence.Digest {
	t.Helper()
	digest, err := bootstrap.SaveProcedure(true)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func read(tb testing.TB, path string) string {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	return string(b)
}

func accessEvidence(tb testing.TB) map[string]string {
	tb.Helper()
	return map[string]string{
		"show interface brief": "Ethernet VLAN Type Mode Status Reason Speed Port\n" +
			"Eth1/3 1 eth access down Link not connected auto --\n" +
			"Eth1/20 1 eth access down Link not connected auto --\n",
		"show mac address-table":    "VLAN MAC Address Type age Secure NTFY Ports\n",
		"show cdp neighbors detail": "Device ID: mgmt\nInterface: mgmt0, Port ID (outgoing port): eth0\n",
		"show port-channel summary": read(tb, "../../vendors/nxos/testdata/port_channels.txt"),
		"show vpc brief":            read(tb, "../../vendors/nxos/testdata/vpc_ready.txt"),
	}
}

func leafNames() []string { return []string{"DC1-LEF01", "DC1-LEF02"} }

// fleet builds both vPC leaves of the synthetic intent from one fixture.
func fleet(tb testing.TB) *inventory.Fleet {
	tb.Helper()
	in, err := fabric.DecodeIntent([]byte(read(tb, "../../testdata/intent.yaml")))
	if err != nil {
		tb.Fatal(err)
	}
	cfgText := read(tb, "../../vendors/nxos/testdata/leaf.cfg")
	f := &inventory.Fleet{Intent: in, SourceEnvironment: "fixture", Generation: evidence.DigestString("generation"), Owners: map[string]string{}}
	r := in.Regions[0]
	for _, name := range []string{"DC1-LEF01", "DC1-LEF02"} {
		s, _ := r.Switch(name)
		cfg := cfgText
		if name == "DC1-LEF02" {
			cfg = strings.NewReplacer(
				"DC1-LEF01", s.Name,
				"198.51.100.11", "198.51.100.12", "198.51.100.12", "198.51.100.11",
				"10.0.0.11", "10.0.0.12", "10.0.0.12", "10.0.0.11",
				"10.0.1.11", "10.0.1.12",
			).Replace(cfgText)
		}
		out := accessEvidence(tb)
		out["show running-config"] = cfg
		sw := nxos.Assemble(tb.Context(), device.Identity{Name: s.Name, Mgmt: s.Mgmt.Addr, Region: r.Name, Role: s.Role}, out)
		f.Switches = append(f.Switches, sw)
		f.Owners[sw.Mgmt.String()] = "cli"
	}
	return f
}

// singleTargetFleet keeps the vPC pair but omits the shared bundle creation.
func singleTargetFleet(tb testing.TB) *inventory.Fleet {
	tb.Helper()
	f := fleet(tb)
	r := f.Intent.Regions[0]
	r.Attachments = slices.DeleteFunc(r.Attachments, func(a *fabric.Attachment) bool { return a.Kind == fabric.AttachVPC })
	return f
}

func bundle(tb testing.TB) *review.Bundle {
	tb.Helper()
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(tb), Switches: leafNames(), Strategy: rollout.Strategy{NoCanary: true}, Now: time.Unix(0, 0)})
	if err != nil {
		tb.Fatal(err)
	}
	if len(b.Items) != 2 || len(b.Waves) != 2 {
		tb.Fatalf("bundle: %d items, %d waves", len(b.Items), len(b.Waves))
	}
	return b
}

// fakeSwitch simulates a device: writes are recorded and, once "end" is
// sent, the planned operations take effect on its configuration.
type fakeSwitch struct {
	activated         []rollout.Service
	mu                sync.Mutex
	cfg               *device.Config
	ops               []plan.Op
	written           []string
	queries           []string
	failAt            int
	panicAt           int
	drift             bool
	losePeer          bool
	changed           bool
	checkpts          []string
	checkpoints       map[string]*device.Config
	health            map[string]string
	saveErr, closeErr error
	saves             int
	restores          []string
}

func (f *fakeSwitch) Run(_ context.Context, cmds []string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, cmds...)
	out := map[string]string{}
	for _, c := range cmds {
		if body, ok := f.health[c]; ok {
			out[c] = body
		}
		if c == "show vpc brief" && f.cfg.Interfaces["port-channel20"].VPC == 20 {
			// The reviewed server attachment adds Po20 after the first write.
			out[c] = strings.Replace(out[c], "configured         : 1", "configured         : 2", 1) +
				"\n20    Po20          up     success     success               100-101,300\n"
		}
		if c == "show nve vni" && f.cfg.NVE != nil {
			for _, service := range f.activated {
				if _, active := f.cfg.NVE.Members[service.VNI]; active {
					out[c] += fmt.Sprintf("\nnve1 %s UnicastBGP Up CP %s [%s]\n", service.VNI, service.Layer, service.Domain)
				}
			}
		}
		if c == "show nve peers" {
			out[c] = f.state()
		}
	}
	return out, nil
}

func (f *fakeSwitch) CheckpointFor(_ context.Context, name string, baseline evidence.Digest, _ []change.Command, _ evidence.Digest) (*device.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if plan.Fingerprint(f.current()) != baseline {
		return nil, change.ErrDrifted
	}
	f.checkpts = append(f.checkpts, name)
	if f.checkpoints == nil {
		f.checkpoints = map[string]*device.Config{}
	}
	f.checkpoints[name] = f.cfg.Clone()
	return f.current(), nil
}

func (f *fakeSwitch) Rollback(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restores = append(f.restores, name)
	original := f.checkpoints[name]
	if original == nil {
		return errLink
	}
	f.cfg = original.Clone()
	return nil
}
func (f *fakeSwitch) Save(_ context.Context, verified, procedure evidence.Digest) (ops.SaveReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !procedure.Valid() || plan.Fingerprint(f.current()) != verified {
		return ops.SaveReceipt{}, change.ErrDrifted
	}
	f.saves++
	return ops.SaveReceipt{Attempted: true, Sent: true, Confirmed: f.saveErr == nil, Uncertain: f.saveErr != nil}, f.saveErr
}

func (f *fakeSwitch) Apply(ctx context.Context, run func(context.Context, apply.Session[*device.Config]) error) (error, error) {
	return run(ctx, f), f.closeErr
}

func (f *fakeSwitch) Read(context.Context) (*device.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.current(), nil
}

var errLink = errors.New("link dropped")

func (f *fakeSwitch) Write(_ context.Context, c change.Command) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := c.Text
	f.written = append(f.written, cmd)
	if len(f.written) == f.panicAt {
		panic("private command")
	}
	if f.failAt > 0 && len(f.written) == f.failAt {
		return errLink
	}
	if cmd == "end" {
		after, err := plan.Simulate(f.cfg, f.ops)
		if err != nil {
			return err
		}
		after.Fingerprint = string(evidence.DigestString(strings.Join(f.written, "\n")))
		f.cfg, f.changed = after, true
	}
	return nil
}

// memJournal keeps every execution record in memory.
type memJournal struct {
	mu      sync.Mutex
	records []apply.Record
}

func (j *memJournal) Execution(string, string) apply.Journal { return j }

func (j *memJournal) Write(_ context.Context, r apply.Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.records = append(j.records, r)
	return nil
}

func switches(tb testing.TB, b *review.Bundle) map[netip.Addr]*fakeSwitch {
	tb.Helper()
	f := fleet(tb)
	out := map[netip.Addr]*fakeSwitch{}
	for _, it := range b.Items {
		sw, err := f.Switch(it.Member.Name)
		if err != nil {
			tb.Fatal(err)
		}
		health := accessEvidence(tb)
		health["show nve vni"] = read(tb, "../../vendors/nxos/testdata/nve_vni.txt")
		health["show bgp l2vpn evpn summary"] = read(tb, "../../vendors/nxos/testdata/bgp.txt")
		health["show ip ospf neighbors"] = read(tb, "../../vendors/nxos/testdata/ospf.txt")
		out[sw.Mgmt] = &fakeSwitch{cfg: sw.Config, ops: it.Ops, health: health, activated: slices.Clone(it.Services.Added.VNIs)}
	}
	return out
}

func executeBundle(tb testing.TB, b *review.Bundle, fakes map[netip.Addr]*fakeSwitch) deploy.Report {
	tb.Helper()
	return deploy.Deploy(tb.Context(), deploy.Request{
		Bundle:  b,
		Dial:    func(a netip.Addr) deploy.Switch { return fakes[a] },
		Journal: &memJournal{},
		Gate:    governance.GateOptions{AckRisk: true},
		Now:     func() time.Time { return time.Unix(0, 0) },
	})
}

func TestGateRefusalContactsNoDevice(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	b.Risk.Class = governance.ClassMajor
	fakes := switches(t, b)
	rep := deploy.Deploy(t.Context(), deploy.Request{
		Bundle: b, Dial: func(a netip.Addr) deploy.Switch { return fakes[a] }, Journal: &memJournal{},
		Now: func() time.Time { return time.Unix(0, 0) },
	})
	if rep.OK() || rep.Decision.Allowed || len(rep.Results) != 0 {
		t.Fatalf("report = %+v", rep)
	}
	for _, f := range fakes {
		if len(f.checkpts) != 0 || len(f.written) != 0 {
			t.Error("a refused gate reached a device")
		}
	}
}

func TestDeployRecordsHealthForReview(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	rep := executeBundle(t, b, switches(t, b))
	for _, r := range rep.Results {
		if r.Before == nil || r.After == nil || len(r.Before.NVEPeers) != 1 {
			t.Errorf("%s health = %+v %+v", r.Switch, r.Before, r.After)
		}
	}
}

func outcomes(rep deploy.Report) []deploy.Outcome {
	var out []deploy.Outcome
	for _, r := range rep.Results {
		out = append(out, r.Outcome)
	}
	return out
}

func TestDeployVerifiesEveryWave(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	rep := executeBundle(t, b, fakes)
	if !rep.OK() {
		t.Fatalf("report = %+v", rep)
	}
	for _, f := range fakes {
		if len(f.checkpts) != 1 || !strings.HasPrefix(f.checkpts[0], "fabric-"+b.ID[:12]) {
			t.Errorf("checkpoints = %v", f.checkpts)
		}
		if f.written[0] != "configure terminal" {
			t.Errorf("first write = %q", f.written[0])
		}
	}
}

func TestDeploySharedBundle(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	before, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []string{"first", "second"} {
		t.Run(attempt, func(t *testing.T) {
			t.Parallel()
			if rep := executeBundle(t, b, switches(t, b)); !rep.OK() || len(rep.Results) != len(b.Items) {
				t.Fatalf("report = %+v", rep)
			}
			after, err := json.Marshal(b)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("execution changed the reviewed bundle: %v", err)
			}
		})
	}
}

func TestDeployStopsOnDrift(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	fakes[netip.MustParseAddr(first.Mgmt)].drift = true
	rep := executeBundle(t, b, fakes)
	got := outcomes(rep)
	if got[0] != deploy.OutcomeDrifted || got[1] != deploy.OutcomeSkipped || rep.StoppedAt != 1 {
		t.Fatalf("outcomes = %v stopped %d", got, rep.StoppedAt)
	}
	if n := len(fakes[netip.MustParseAddr(first.Mgmt)].written); n != 0 {
		t.Errorf("drifted switch received %d writes", n)
	}
}

func TestDeployUncertainAfterPartialWrite(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	fakes[netip.MustParseAddr(first.Mgmt)].failAt = 3
	rep := executeBundle(t, b, fakes)
	got := outcomes(rep)
	if got[0] != deploy.OutcomeUncertain || got[1] != deploy.OutcomeSkipped {
		t.Fatalf("outcomes = %v", got)
	}
	if rep.Results[0].Checkpoint == "" {
		t.Error("uncertain result lost its checkpoint name")
	}
}

func TestDeployStopsOnHealthLoss(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	fakes[netip.MustParseAddr(first.Mgmt)].losePeer = true
	rep := executeBundle(t, b, fakes)
	got := outcomes(rep)
	if got[0] != deploy.OutcomeDegraded || got[1] != deploy.OutcomeSkipped {
		t.Fatalf("outcomes = %v", got)
	}
	if len(rep.Results[0].Lost) != 1 {
		t.Errorf("lost = %v", rep.Results[0].Lost)
	}
}

func TestBundleRoundTripAndTamper(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	dir := writeBundle(t, b)
	back, err := review.ReadBundle(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if back.ID != b.ID || len(back.Items) != 2 || len(back.Items[0].Ops) == 0 {
		t.Fatalf("read back %+v", back)
	}
	path := dir + "/plans/DC1-LEF01.json"
	body := read(t, path)
	if err := os.WriteFile(path, []byte(strings.Replace(body, "\"vlan 300\"", "\"vlan 301\"", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := review.ReadBundle(t.Context(), dir); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("tampered bundle: %v", err)
	}
}

func (f *fakeSwitch) state() string {
	peers := "Interface Peer-IP State LearnType Uptime Router-Mac\n--------- ------- -----\nnve1 10.0.1.200 Up CP 1d n/a\n"
	if f.changed && f.losePeer {
		peers = "Interface Peer-IP State LearnType Uptime Router-Mac\n--------- ------- -----\n"
	}
	return peers
}

func (f *fakeSwitch) current() *device.Config {
	c := f.cfg
	if f.drift {
		c = c.Clone()
		c.Fingerprint = "drifted"
	}
	return c
}

func TestPlanRejectsChangedScheduleAndSavePolicy(t *testing.T) {
	t.Parallel()
	for _, edit := range []string{"skip", "duplicate", "role", "region", "peer", "save"} {
		t.Run(edit, func(t *testing.T) {
			t.Parallel()
			b := bundle(t)
			ctx := t.Context()
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := review.WriteBundle(ctx, st, b); err != nil {
				t.Fatal(err)
			}
			var m map[string]json.RawMessage
			if err := st.ReadJSON(ctx, "manifest.json", 0, &m); err != nil {
				t.Fatal(err)
			}
			w := b.Waves
			switch edit {
			case "skip":
				w = w[1:]
			case "duplicate":
				w = append(w, w[0])
			case "role":
				w[0].Switches[0].Role = fabric.RoleSpine
			case "region":
				w[0].Switches[0].Region = "another"
			case "peer":
				w[0].Switches[0].VPCPeer = "other"
			case "save":
				m["save"] = json.RawMessage("true")
			}
			m["waves"], err = json.Marshal(w)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.WriteJSON(ctx, "manifest.json", m); err != nil {
				t.Fatal(err)
			}
			if _, err := review.ReadBundle(ctx, st.Root()); !errors.Is(err, review.ErrTampered) {
				t.Fatalf("modified manifest accepted: %v", err)
			}
		})
	}
}

func TestReviewedCheckpointAndExecution(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"none", "close", "save", "health", "missing health", "lost checkpoint receipt"} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Switches: leafNames(), Strategy: rollout.Strategy{NoCanary: true}, SaveProcedure: reviewedSave(t), Now: time.Unix(0, 0)})
			if err != nil {
				t.Fatal(err)
			}
			fakes := switches(t, b)
			dial := func(addr netip.Addr) deploy.Switch { return fakes[addr] }
			first, _ := b.Item(b.Waves[0].Switches[0].Name)
			addr := first.Plan.Target().Mgmt
			sw := fakes[addr]
			switch fault {
			case "close":
				sw.closeErr = errLink
			case "save":
				sw.saveErr = errLink
			case "health":
				sw.losePeer = true
			case "missing health":
				delete(sw.health, "show bgp l2vpn evpn summary")
			}
			root := t.TempDir()
			st, err := store.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			lstore, err := filelease.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			reviewer := "reviewer"
			approve := func(d evidence.Digest, _ ndevice.Device) error {
				if !d.Valid() {
					return review.ErrTampered
				}
				return nil
			}
			run := func(b *review.Bundle) (deploy.Report, *journal.Attempt) {
				t.Helper()
				a, err := journal.StartAttempt(ctx, root, b.ID)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = a.Close() })
				r := deploy.Deploy(ctx, deploy.Request{Bundle: b, Attempt: a.ID, Dial: dial, Journal: a, Gate: governance.GateOptions{AckRisk: true},
					Authorize: func(ndevice.Device) error { return nil }, Leases: lease.NewManager(lstore, nil),
					Holder: lease.Holder{Tool: "fabric", Actor: reviewer}, ApproveRestore: approve,
					Checkpointed: func(ctx context.Context, cp deploy.CheckpointReceipt) error {
						if fault == "lost checkpoint receipt" {
							return errLink
						}
						_, err := st.WriteJSON(ctx, deploy.CheckpointPath(st.Root(), a.ID, cp.Mgmt), cp)
						return err
					}})
				return r, a
			}
			rep, a := run(b)
			if len(rep.Results) != len(b.Items) {
				t.Fatalf("outcomes %+v", rep)
			}
			r := rep.Results[0]
			if fault == "missing health" || fault == "lost checkpoint receipt" {
				if r.Outcome != deploy.OutcomeFailed || len(sw.written) != 0 || rep.Results[1].Outcome != deploy.OutcomeSkipped {
					t.Fatalf("unsafe precheck %+v", rep)
				}
				return
			}
			rec, err := a.Record(ctx, first.Plan.Meta().ID, first.Plan.Target().ID)
			if err != nil || rec.Mode != apply.ModeExecute {
				t.Fatal(rec, err)
			}
			if fault != "none" {
				want := map[string]deploy.Outcome{"save": deploy.OutcomeSaveFailed, "health": deploy.OutcomeDegraded, "close": deploy.OutcomeUncertain}[fault]
				if r.Outcome != want || rep.Results[1].Outcome != deploy.OutcomeSkipped || fault == "close" && (rec.Status != apply.StatusUncertain || rec.Stage != apply.StageClose) {
					t.Fatal(r, rep.Results[1], rec)
				}
			}
			// A killed process leaves checkpoint and command receipts for show.
			partial, err := deploy.ReadReport(ctx, root, a, b)
			if err != nil || !partial.Interrupted || partial.Results[0].Record == nil {
				t.Fatal(partial, err)
			}
			if fault == "save" || fault == "none" {
				want := ops.SaveReceipt{Attempted: true, Sent: true, Confirmed: fault == "none", Uncertain: fault == "save"}
				for _, receipt := range []*ops.SaveReceipt{r.SaveReceipt, rec.SaveReceipt, partial.Results[0].SaveReceipt} {
					if receipt == nil || *receipt != want {
						t.Fatalf("save receipt %+v, want %+v", receipt, want)
					}
				}
			}
			if partial.Results[0].Saved != (fault == "none") {
				t.Fatalf("journaled save not recovered accurately: %+v", partial.Results[0])
			}
			if fault == "none" {
				// Simulate a distinct read-only startup observation for both switches.
				startup := make(map[netip.Addr]startupSwitch)
				for _, row := range rep.Results {
					item, _ := b.Item(row.Switch)
					ip := item.Plan.Target().Mgmt
					startup[ip] = startupSwitch{fakes[ip], row.Record.Observed, item.SaveProcedure}
				}
				dial = func(addr netip.Addr) deploy.Switch { return startup[addr] }
				if proof, ok := deploy.Verify(ctx, root, b, partial, a, dial); !ok {
					t.Fatalf("verified writes and saves lost with summary: %+v", proof)
				}
				partial.Results[0].Saved = false
				if _, ok := deploy.Verify(ctx, root, b, partial, a, dial); ok {
					t.Fatal("contradictory save evidence accepted")
				}
				partial.Results[0].Saved = true
				partial.Results[0].Record.Observed = evidence.DigestString("different readback")
				if _, ok := deploy.Verify(ctx, root, b, partial, a, dial); ok {
					t.Fatal("contradictory configuration receipt accepted")
				}
			}
			if _, err := st.WriteJSON(ctx, deploy.ReportPath(st.Root(), a.ID), rep); err != nil {
				t.Fatal(err)
			}
			at, err := journal.OpenAttempt(ctx, root, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = at.Close() })
			got, err := deploy.ReadReport(ctx, root, at, b)
			if err != nil {
				t.Fatal(err)
			}
			writes, checks, saves := len(sw.written), len(sw.checkpts), sw.saves
			proofs, ok := deploy.Verify(ctx, root, b, got, at, dial)
			if ok != (fault == "none") || len(sw.written) != writes || len(sw.checkpts) != checks || sw.saves != saves {
				t.Fatalf("read-only verification: %v %+v", ok, proofs)
			}
			if fault != "none" {
				return
			}
			if len(sw.activated) == 0 {
				t.Fatal("test requires a newly activated VNI")
			}
			active := sw.activated
			sw.activated = nil
			if _, ok := deploy.Verify(ctx, root, b, got, at, dial); ok {
				t.Fatal("verified missing new VNI")
			}
			sw.activated = active
			rollback, err := deploy.PlanRestore(ctx, root, at, b, addr, sw, "", governance.Record{Requester: "author"}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if rollback.Environment != b.Environment || rollback.Generation != b.Generation || rollback.ExecutionOwner != b.ExecutionOwner || rollback.Snapshot != b.Snapshot ||
				!slices.Equal(rollback.Items[0].Services.Removed.VNIs, first.Services.Added.VNIs) {
				t.Fatal("restore lost source bindings or retirement targets")
			}
			if rollback.ID == b.ID || len(sw.restores) != 0 || !strings.Contains(rollback.Items[0].Review, r.Checkpoint) {
				t.Fatal("restore plan binding")
			}
			dir, err := store.Open(filepath.Join(root, "plans", rollback.ID))
			if err != nil {
				t.Fatal(err)
			}
			if err := review.WriteBundle(ctx, dir, rollback); err != nil {
				t.Fatal(err)
			}
			rollback, err = review.ReadBundle(ctx, dir.Root())
			if err != nil {
				t.Fatal(err)
			}
			if err := deploy.CheckRestore(ctx, root, at, b, rollback.Items[0], rollback.RestoreHealth); err != nil {
				t.Fatalf("reviewed checkpoint: %v", err)
			}
			if err := deploy.CheckRestore(ctx, root, at, b, rollback.Items[0], nil); !errors.Is(err, review.ErrTampered) {
				t.Fatalf("removed checkpoint health: %v", err)
			}
			altered := *rollback.Items[0]
			altered.Services = rollout.Transition{}
			if err := deploy.CheckRestore(ctx, root, at, b, &altered, rollback.RestoreHealth); !errors.Is(err, review.ErrTampered) {
				t.Fatalf("removed restore targets: %v", err)
			}
			reviewer = "author"
			denied, _ := run(rollback)
			if len(denied.Denied) == 0 || len(sw.restores) != 0 {
				t.Fatal("self approval accepted")
			}
			reviewer = "reviewer"
			sw.drift = true
			drift, _ := run(rollback)
			if drift.Results[0].Outcome != deploy.OutcomeDrifted || len(sw.restores) != 0 {
				t.Fatal(drift)
			}
			sw.drift = false
			recovered, ra := run(rollback)
			if !recovered.OK() || len(sw.restores) != 1 || sw.cfg.Fingerprint != r.CheckpointFingerprint || ra.ID == a.ID {
				t.Fatal(recovered, sw.restores)
			}
			if _, ok := deploy.Verify(ctx, root, rollback, recovered, ra, dial); !ok {
				t.Fatal("checkpoint verification failed")
			}
			n := len(sw.checkpts)
			again, repeated := run(rollback)
			if !again.OK() || len(sw.checkpts) != n || len(sw.restores) != 1 || again.Results[0].Record.Status != apply.StatusSatisfied {
				t.Fatal(again)
			}
			if _, ok := deploy.Verify(ctx, root, rollback, again, repeated, dial); !ok {
				t.Fatal("satisfied checkpoint verification failed")
			}
			// Restoring an unrelated configuration must not pass native readback proof.
			sw.cfg = sw.checkpoints[recovered.Results[0].Checkpoint].Clone()
			sw.checkpoints[r.Checkpoint] = sw.cfg.Clone()
			bad, _ := run(rollback)
			if bad.Results[0].Outcome != deploy.OutcomeUncertain {
				t.Fatal(bad)
			}
		})
	}
}

func TestBundleBindsObservedHostname(t *testing.T) {
	t.Parallel()
	f := singleTargetFleet(t)
	sw := f.Switches[0]
	_, target, _ := f.Intent.Locate(sw.Name)
	sw.Config.Hostname = "declared-alias"
	req := review.PlanRequest{Fleet: f, Switches: []string{sw.Name}}
	b, err := review.PlanContext(t.Context(), req)
	if err != nil || len(b.Refused) != 1 || len(b.Items) != 0 {
		t.Fatalf("unexpected accepted hostname mismatch: %v %v", b, err)
	}
	target.Aliases = []string{"DECLARED-ALIAS"}
	b, err = review.PlanContext(t.Context(), req)
	if err != nil || len(b.Items) != 1 {
		t.Fatalf("declared alias refused: %v %v", b, err)
	}
	b, err = review.ReadBundle(t.Context(), writeBundle(t, b))
	if err != nil || b.Items[0].Hostname != "declared-alias" {
		t.Fatalf("lost reviewed hostname: %v %v", b, err)
	}
	fakes := switches(t, b)
	switched := fakes[sw.Mgmt]
	switched.cfg.Hostname = "moved"
	rep := executeBundle(t, b, fakes)
	if rep.OK() || len(switched.written) > 0 || len(switched.checkpts) > 0 {
		t.Fatalf("wrong hostname reached checkpoint: %+v", rep)
	}
	switched.cfg.Hostname = "declared-alias"
	if rep := executeBundle(t, b, fakes); !rep.OK() {
		t.Fatalf("declared alias failed deployment: %+v", rep)
	}
}

func TestPlanCountsUniqueDisruptedEndpoints(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	// Isolate the impact of a VLAN change and port reset from new assignments.
	f.Intent.Regions[0].Attachments = nil
	sw := f.Switches[0]
	vlan := sw.Config.VLANs[100]
	vlan.Name = "old-web"
	sw.Config.VLANs[100] = vlan
	before, err := f.Intent.Clone()
	if err != nil {
		t.Fatal(err)
	}
	oldNetwork, _ := before.Regions[0].Network(100)
	oldNetwork.Name = vlan.Name
	before.Regions[0].Attachments = []*fabric.Attachment{{Switch: sw.Name, Interface: "Ethernet1/2", Mode: new(fabric.PortAccess), Networks: []fabric.VLAN{200}}}
	req := review.PlanRequest{Fleet: f, Before: before, Switches: []string{sw.Name}, Reset: map[string][]string{sw.Name: {"Ethernet1/2"}}}
	sw.State.MACs = []device.MACEntry{
		{VLAN: 100, Port: "Ethernet1/2", MAC: "5254.0000.abcd"},
		{VLAN: 100, Port: "Ethernet1/9", MAC: "5254.0000.abcd"},
		{VLAN: 100, Port: "Ethernet1/9", MAC: "5254.0000.abce"},
		{VLAN: 100, RemoteVTEP: "192.0.2.1", MAC: "5254.0000.abcf"},
		{VLAN: 100, PeerLearned: true, Port: "port-channel100", MAC: "5254.0000.abd0"},
	}
	b, err := review.PlanContext(t.Context(), req)
	if err != nil || len(b.Items) != 1 {
		t.Fatalf("planning affected objects: %v, %v", b, err)
	}
	it := b.Items[0]
	if !slices.Contains(it.Impact.Disruptive, "vlan:100") || !slices.Contains(it.Impact.Disruptive, "port:Ethernet1/2") || it.Impact.Endpoints != 2 || b.Risk.Endpoints != 2 {
		t.Fatalf("overlapping footprint: %+v, risk %+v", it.Impact, b.Risk)
	}
	fakes := switches(t, b)
	target := fakes[sw.Mgmt]
	target.health["show mac address-table"] += "* 100 5254.0000.abcd dynamic 0 F F Eth1/2\n* 100 5254.0000.abce dynamic 0 F F Eth1/9\n* 100 5254.0000.abcf dynamic 0 F F Eth1/10\n"
	rep := executeBundle(t, b, fakes)
	if rep.OK() || rep.Results[0].Outcome != deploy.OutcomeDrifted || len(target.written) != 0 {
		t.Fatalf("increased live impact: %+v", rep)
	}
	target.health["show mac address-table"] = strings.Replace(target.health["show mac address-table"], "* 100 5254.0000.abcd dynamic 0 F F Eth1/2\n", "", 1)
	rep = executeBundle(t, b, fakes)
	if rep.OK() || rep.Results[0].Outcome != deploy.OutcomeDrifted || len(target.written) != 0 {
		t.Fatalf("replaced endpoint with same count: %+v", rep)
	}
	sw.Coverage = sw.Coverage.With(device.DimMACs, evidence.StatusPartial)
	b, err = review.PlanContext(t.Context(), req)
	if err != nil || len(b.Items) != 0 || len(b.Refused) != 1 || !strings.Contains(b.Refused[0].Reason, "MAC") {
		t.Fatalf("unknown impact: %+v, %v", b, err)
	}
}

func TestPlanRequiresExplicitTargets(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	for _, req := range []review.PlanRequest{
		{Region: "missing"}, {Switches: []string{"missing"}}, {Region: "dc1", Switches: []string{f.Switches[0].Name, "missing"}},
	} {
		req.Fleet = f
		if b, err := review.PlanContext(t.Context(), req); err == nil || b != nil {
			t.Fatalf("accepted missing target: %+v, %v", b, err)
		}
	}
}

func TestProvisionDistinguishesMissingAndIncompleteTargets(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Switches[1].Coverage = f.Switches[1].Coverage.With(device.DimConfig, evidence.StatusPartial)
	f.Switches[0].Coverage = f.Switches[0].Coverage.With(device.DimMACs, evidence.StatusPartial)
	out, err := review.ProvisionContext(t.Context(), review.ProvisionRequest{
		Fleet: f, Intent: f.Intent, Request: provision.AddNetwork{Region: "dc1", VLAN: 400, Name: "new"},
	})
	if err != nil || out.Bundle == nil {
		t.Fatalf("provision: %v, %v", out, err)
	}
	b := out.Bundle
	if len(b.Items) != 1 || len(b.Items[0].Impact.Disruptive) != 0 || len(b.Refused) != 2 || b.Refused[0].Switch != f.Switches[1].Name || b.Refused[1].Switch != "DC1-BDR01" || !slices.Equal(out.Unobserved, []string{"DC1-BDR01"}) {
		t.Fatalf("incorrect partial creation plan: %+v, unobserved: %v", b, out.Unobserved)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := review.WriteBundle(t.Context(), st, b); err == nil || !strings.Contains(err.Error(), f.Switches[1].Name) {
		t.Fatalf("published partially refused plan: %v", err)
	}
	report := deploy.Deploy(t.Context(), deploy.Request{Bundle: b})
	if len(report.Denied) == 0 {
		t.Fatalf("did not refuse at deployment: %+v", report)
	}
	// A genuinely scoped creation has all its prerequisites even when the
	// forwarding table was not collected, in preview and at execution.
	out, err = review.ProvisionContext(t.Context(), review.ProvisionRequest{
		Fleet: f, Intent: f.Intent, Request: provision.AddNetwork{Region: "dc1", VLAN: 401, Name: "new", Switches: []string{f.Switches[0].Name}},
	})
	if err != nil || out.Bundle == nil || len(out.Bundle.Items) != 1 {
		t.Fatalf("creation plan: %+v, %v", out, err)
	}
	fakes := switches(t, out.Bundle)
	fake := fakes[f.Switches[0].Mgmt]
	delete(fake.health, "show mac address-table")
	if rep := executeBundle(t, out.Bundle, fakes); !rep.OK() || slices.Contains(fake.queries, "show mac address-table") {
		t.Fatalf("creation queried unnecessary forwarding evidence: %+v, %v", rep, fake.queries)
	}
}

func TestReauthorizationStopsAfterCheckpoint(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	sw := fakes[first.Plan.Target().Mgmt]
	calls := 0
	rep := deploy.Deploy(t.Context(), deploy.Request{
		Bundle: b, Dial: func(addr netip.Addr) deploy.Switch { return fakes[addr] },
		Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
		Now: func() time.Time { return time.Unix(0, 0) },
		Reauthorize: func(d ndevice.Device) error {
			calls++
			member, ok := b.Item(d.ID)
			if !ok || (d.ID != first.Member.Name && d.ID != first.Member.VPCPeer) {
				t.Errorf("unexpected reauthorization of %q", d.ID)
				return review.ErrTampered
			}
			want := deploy.ItemDevice(member)
			if d.ID != want.ID || d.Mgmt != want.Mgmt || d.Site != want.Site {
				t.Errorf("wrong reviewed identity: %+v", d)
			}
			if len(sw.checkpts) > 0 {
				return review.ErrTampered
			}
			return nil
		},
	})
	if rep.OK() || calls < 2 || len(sw.checkpts) != 1 || len(sw.written) != 0 || rep.Results[1].Outcome != deploy.OutcomeSkipped {
		t.Fatalf("revoked permission failed to stop writes: calls=%d, result=%+v", calls, rep)
	}
}

func TestReviewedSnapshotRejectsInventoryViewDrift(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	byAddr := map[netip.Addr]ndevice.Device{}
	for _, it := range b.Items {
		d := it.Plan.Target()
		byAddr[d.Mgmt] = d
		if it.Peer != nil {
			byAddr[it.Peer.Device.Mgmt] = it.Peer.Device
		}
	}
	src := t.TempDir()
	var devices []ndevice.Device
	for _, d := range byAddr {
		devices = append(devices, d)
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: "show running-config", Raw: "hostname " + d.Name, RecordedAt: time.Now()}}}
		if err := snapshot.WriteExport(t.Context(), filepath.Join(src, d.Mgmt.String()), "lab", d, c); err != nil {
			t.Fatal(err)
		}
	}
	profile := nboot.Environment{Name: "lab", CacheDir: t.TempDir()}
	inv, _ := ndevice.New(devices)
	_, set, err := snapshot.ImportSet(t.Context(), profile.CacheDir, profile.Name, inv, src, false)
	if err != nil {
		t.Fatal(err)
	}
	b.Environment = profile.Name
	b.Snapshot = evidence.Digest(set.ID)
	if ds, err := bootstrap.ReviewedDevices(t.Context(), profile, inv, b); err != nil || len(ds) != len(devices) {
		t.Fatalf("reviewed devices %d: %v", len(ds), err)
	}
	devices[0].Labels = map[string]string{"view": "west"}
	other, _ := ndevice.New(devices)
	if _, err := bootstrap.ReviewedDevices(t.Context(), profile, other, b); err == nil {
		t.Fatal("a replacement view inherited the reviewed plan")
	}
}

func TestSaveProcedureIsBoundToBundle(t *testing.T) {
	t.Parallel()
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Switches: leafNames(), SaveProcedure: reviewedSave(t)})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, item := range b.Items {
		if item.SaveProcedure != reviewedSave(t) {
			t.Fatal("missing approved procedure")
		}
	}
	b.Items[0].SaveProcedure = evidence.DigestString("another procedure")
	if err := b.Validate(); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("changed digest accepted: %v", err)
	}
	b.Items[0].SaveProcedure = ""
	b.ID, err = review.BundleID(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("missing procedure accepted: %v", err)
	}
}

func TestPlanRefusesMissingDeclaredTargets(t *testing.T) {
	t.Parallel()
	for _, region := range []string{"", "dc1"} {
		f := fleet(t)
		req := review.PlanRequest{Fleet: f, Region: region}
		b, err := review.PlanContext(t.Context(), req)
		if err != nil || len(b.Items) != 2 || len(b.Refused) != 2 || b.RefusalError() == nil || b.Refused[0].Switch != "DC1-BDR01" || b.Refused[1].Switch != "DC1-SPN01" {
			t.Fatalf("incomplete selection %q: %+v, %v", region, b, err)
		}
		f.Switches = nil
		b, err = review.PlanContext(t.Context(), req)
		if err != nil || len(b.Refused) != 4 || len(b.Items) != 0 {
			t.Fatalf("empty observation %q: %+v, %v", region, b, err)
		}
	}
}

func TestBundleBindsExecutionContext(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	if b.Environment == "" || !b.Generation.Valid() || b.ExecutionOwner != "cli" {
		t.Fatalf("unbound review: %+v", b)
	}
	for _, change := range []func(*review.Bundle){
		func(b *review.Bundle) { b.Environment = "elsewhere" },
		func(b *review.Bundle) { b.Generation = evidence.DigestString("replacement") },
		func(b *review.Bundle) { b.ExecutionOwner = "motor" },
	} {
		other := *b
		change(&other)
		if err := other.Validate(); !errors.Is(err, review.ErrTampered) {
			t.Fatalf("unbound execution metadata: %v", err)
		}
	}
	for _, owner := range []string{"motor", ""} {
		f := fleet(t)
		for key := range f.Owners {
			f.Owners[key] = owner
		}
		other, err := review.Plan(review.PlanRequest{Fleet: f, Switches: leafNames()})
		if err != nil || other.ExecutionOwner != owner {
			t.Fatalf("unexpected ownership: %+v, %v", other, err)
		}
		if rep := executeBundle(t, other, nil); rep.OK() || len(rep.Denied) == 0 {
			t.Fatalf("executed as %q: %+v", owner, rep)
		}
	}
}

func TestWaveAuthorizationPrecedesDial(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	rep := deploy.Deploy(t.Context(), deploy.Request{
		Bundle: b, Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
		Reauthorize: func(ndevice.Device) error { return review.ErrTampered },
		Dial:        func(netip.Addr) deploy.Switch { t.Error("dial after authorization failed"); return nil },
	})
	if rep.OK() || rep.StoppedAt != 1 || !slices.Equal(outcomes(rep), []deploy.Outcome{deploy.OutcomeSkipped, deploy.OutcomeSkipped}) {
		t.Fatalf("wave authorization: %+v", rep)
	}
}

func TestWritePanicStopsAtUncertainRecord(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	devices := switches(t, b)
	for _, sw := range devices {
		sw.panicAt = 1
	}
	report := executeBundle(t, b, devices)
	if report.StoppedAt != 1 || !slices.Equal(outcomes(report), []deploy.Outcome{deploy.OutcomeUncertain, deploy.OutcomeSkipped}) {
		t.Fatalf("wave not stopped: %+v", report)
	}
	got := report.Results[0]
	if got.Outcome != deploy.OutcomeUncertain || got.Record == nil || !got.Record.Sent() || strings.Contains(got.Detail, "private") {
		t.Fatalf("panic not safely recorded: %+v", got)
	}
}
