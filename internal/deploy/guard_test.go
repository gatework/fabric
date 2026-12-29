package deploy_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/authz"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/lease"
	filelease "github.com/gatework/netops/v2/store/lease"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/review"
)

func TestOldPlanWithoutPortEvidenceCannotOpenDevice(t *testing.T) {
	t.Parallel()
	f := singleTargetFleet(t)
	f.Intent.Regions[0].VPCPairs = nil
	b, err := review.Plan(review.PlanRequest{Fleet: f, Switches: []string{f.Switches[0].Name}})
	if err != nil || len(b.Items) != 1 || len(b.Items[0].AccessTargets) == 0 || b.Items[0].PeerMgmt != "" {
		t.Fatalf("expected standalone host assignment: %+v, %v", b, err)
	}
	b.Items[0].AccessTargets = nil
	b.Format = 0
	b.ID, err = review.BundleID(b)
	if err != nil {
		t.Fatal(err)
	}
	rep := deploy.Deploy(t.Context(), deploy.Request{
		Bundle: b, Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
		Dial: func(netip.Addr) deploy.Switch {
			t.Error("legacy plan opened a session")
			return &fakeSwitch{}
		},
	})
	if rep.OK() || len(rep.Denied) == 0 || len(rep.Results) != 0 {
		t.Fatalf("accepted unsupported plan: %+v", rep)
	}
}

func TestInconsistentAccessPeerPreventsFirstCheckpoint(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	peer := fakes[b.Items[1].Plan.Target().Mgmt]
	peer.health["show vpc brief"] = read(t, "../../vendors/nxos/testdata/vpc.txt")
	report := executeBundle(t, b, fakes)
	if report.OK() || report.StoppedAt != 1 {
		t.Fatalf("accepted inconsistent peer: %+v", report)
	}
	for _, sw := range fakes {
		if len(sw.checkpts)+len(sw.written) != 0 {
			t.Fatal("inconsistent access reached a switch")
		}
	}
}

func TestNonAccessChangeRequiresLiveVPC(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Intent.Regions[0].Attachments = nil
	b, err := review.Plan(review.PlanRequest{Fleet: f, Switches: []string{f.Switches[0].Name}})
	if err != nil || len(b.Items) != 1 || len(b.Items[0].AccessTargets) != 0 {
		t.Fatalf("expected single non-access change: %+v, %v", b, err)
	}
	fakes := switches(t, b)
	sw := fakes[f.Switches[0].Mgmt]
	sw.health["show vpc brief"] = strings.Replace(sw.health["show vpc brief"], "peer is alive", "peer is down", 1)
	rep := executeBundle(t, b, fakes)
	if rep.OK() || rep.StoppedAt != 1 || len(sw.written) != 0 || len(sw.checkpts) != 0 {
		t.Fatalf("unhealthy peer reached checkpoint: %+v", rep)
	}
}

func TestDeployRefusesUnauthorizedSwitches(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	p, err := authz.Decode([]byte("roles: [{name: ops, permissions: [deploy], scope: ['id=" + b.Items[0].Member.Name + "']}]\nbindings: {alice: [ops]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	rep := deploy.Deploy(t.Context(), deploy.Request{
		Bundle: b, Dial: func(a netip.Addr) deploy.Switch { return fakes[a] }, Journal: &memJournal{},
		Authorize: func(d ndevice.Device) error { return p.Authorize("alice", authz.PermDeploy, d) },
		Gate:      governance.GateOptions{AckRisk: true},
	})
	if rep.OK() || len(rep.Denied) != len(b.Items)-1 || len(rep.Results) != 0 {
		t.Fatalf("report = %+v", rep)
	}
	for _, f := range fakes {
		if len(f.checkpts) != 0 || len(f.written) != 0 {
			t.Error("an unauthorized bundle reached a device")
		}
	}
}

func TestDeployHonorsLeasesOfOtherTools(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	st, err := filelease.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := lease.NewManager(st, nil)
	first := deploy.ItemDevice(b.Items[0])
	other, err := m.Acquire(t.Context(), []string{lease.Key(first)}, lease.Holder{Tool: "firemon", Actor: "bob"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	req := deploy.Request{
		Bundle: b, Dial: func(a netip.Addr) deploy.Switch { return fakes[a] }, Journal: &memJournal{},
		Leases: m, Holder: lease.Holder{Tool: "fabric", Actor: "alice"}, Gate: governance.GateOptions{AckRisk: true},
	}
	rep := deploy.Deploy(t.Context(), req)
	if rep.OK() || rep.StoppedAt != 1 || !strings.Contains(rep.Results[0].Detail, "firemon/bob") {
		t.Fatalf("lease conflict not reported: %+v", rep.Results)
	}
	for _, f := range fakes {
		if len(f.written) != 0 {
			t.Fatal("a leased switch was written")
		}
	}
	if err := m.Release(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if rep := deploy.Deploy(t.Context(), req); !rep.OK() {
		t.Fatalf("deploy after release: %+v", rep.Results)
	}
	keys := make([]string, 0, len(b.Items))
	for _, it := range b.Items {
		keys = append(keys, lease.Key(deploy.ItemDevice(it)))
	}
	if held, _ := m.Holders(t.Context(), keys); len(held) != 0 {
		t.Errorf("leases left behind: %+v", held)
	}
}

func TestItemDeviceCarriesRoleName(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	d := deploy.ItemDevice(b.Items[0])
	if d.Role != b.Items[0].Member.Role.String() || d.Role == "" {
		t.Fatalf("role = %q, want %q", d.Role, b.Items[0].Member.Role)
	}
	p, err := authz.Decode([]byte("roles: [{name: leaf, permissions: [deploy], scope: ['role=" + d.Role + "']}]\nbindings: {alice: [leaf]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Authorize("alice", authz.PermDeploy, d); err != nil {
		t.Fatalf("role scope does not match: %v", err)
	}
}

type interruptedRead struct {
	*fakeSwitch
	cancel context.CancelFunc
}

func (s interruptedRead) Read(context.Context) (*device.Config, error) {
	s.cancel()
	return nil, context.Canceled
}

func TestDeployReleasesLeasesOnCancellation(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	st, err := filelease.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := lease.NewManager(st, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rep := deploy.Deploy(ctx, deploy.Request{
		Bundle: b, Dial: func(a netip.Addr) deploy.Switch { return interruptedRead{fakes[a], cancel} }, Journal: &memJournal{},
		Leases: m, Holder: lease.Holder{Tool: "fabric", Actor: "ops"}, Gate: governance.GateOptions{AckRisk: true},
	})
	first := b.Waves[0].Switches[0]
	it, _ := b.Item(first.Name)
	held, err := m.Holders(t.Context(), []string{lease.Key(deploy.ItemDevice(it))})
	if err != nil || len(held) != 0 || rep.StoppedAt != 1 || rep.Results[1].Outcome != deploy.OutcomeSkipped {
		t.Fatalf("cancelled precheck: report=%+v leases=%v err=%v", rep, held, err)
	}
	for _, f := range fakes {
		if len(f.written) != 0 || len(f.checkpts) != 0 {
			t.Fatal("interrupted precheck reached a checkpoint or write")
		}
	}
}

func TestDeployDoesNotRenewAnotherAttempt(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	st, err := filelease.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := lease.NewManager(st, nil)
	wave := b.Waves[0]
	it, _ := b.Item(wave.Switches[0].Name)
	key := lease.Key(deploy.ItemDevice(it))
	holder := lease.Holder{Tool: "fabric", Actor: "operator", Purpose: b.ID}
	original, err := m.Acquire(t.Context(), []string{key}, holder, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	report := deploy.Deploy(t.Context(), deploy.Request{Bundle: b, Attempt: "second-attempt", Leases: m, Holder: holder,
		Gate: governance.GateOptions{AckRisk: true}, Dial: func(netip.Addr) deploy.Switch { t.Error("lease conflict contacted switch"); return nil },
	})
	held, err := m.Holders(t.Context(), []string{key})
	if err != nil || len(held) != 1 || held[0].Token != original.Leases[0].Token || report.StoppedAt != 1 || report.Results[0].Outcome != deploy.OutcomeFailed {
		t.Fatalf("another attempt reused a live lease: %+v, %v, %v", report, held, err)
	}
}

func TestSingleTargetHonorsLeaseOnUnchangedPeer(t *testing.T) {
	t.Parallel()
	f := singleTargetFleet(t)
	b, err := review.Plan(review.PlanRequest{Fleet: f, Switches: []string{f.Switches[0].Name}})
	if err != nil || len(b.Items) != 1 || b.Items[0].PeerMgmt != f.Switches[1].Mgmt.String() {
		t.Fatalf("missing peer lease binding: %v, %v", b, err)
	}
	m := lease.NewManager(&leaseStore{leases: make(map[string]lease.Lease)}, nil)
	_, err = m.Acquire(t.Context(), []string{f.Switches[1].Mgmt.String()}, lease.Holder{Tool: "other"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rep := deploy.Deploy(t.Context(), deploy.Request{
		Bundle: b, Journal: &memJournal{}, Leases: m, Holder: lease.Holder{Tool: "fabric"},
		Gate: governance.GateOptions{AckRisk: true},
		Dial: func(netip.Addr) deploy.Switch {
			t.Error("peer conflict reached device")
			return nil
		},
	})
	if rep.OK() || rep.StoppedAt != 1 || len(rep.Results) != 1 || rep.Results[0].Outcome != deploy.OutcomeFailed {
		t.Fatalf("peer conflict did not stop the wave: %+v", rep)
	}
}

// Both leaves are planned, so neither has an unchanged-peer baseline.
// Revoking either prerequisite before the first wave must prevent both dials.
func TestPlannedPeerAuthorization(t *testing.T) {
	t.Parallel()
	for _, grant := range []string{"neither", "view only", "deploy only", "revoke after checkpoint", "both"} {
		t.Run(grant, func(t *testing.T) {
			t.Parallel()
			b := bundle(t)
			fakes := switches(t, b)
			first, _ := b.Item(b.Waves[0].Switches[0].Name)
			second, _ := b.Item(b.Waves[1].Switches[0].Name)
			left, right := first.Plan.Target().Mgmt, second.Plan.Target().Mgmt
			if first.Member.VPCPeer != second.Member.Name || first.Peer != nil {
				t.Fatal("fixture must have both vPC peers in the same plan")
			}
			dials := 0
			rep := deploy.Deploy(t.Context(), deploy.Request{
				Bundle: b, Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
				Now:       func() time.Time { return time.Unix(0, 0) },
				Authorize: func(ndevice.Device) error { return nil },
				Reauthorize: func(d ndevice.Device) error {
					if d.Mgmt == right && (grant == "neither" || grant == "view only" ||
						grant == "revoke after checkpoint" && len(fakes[left].checkpts) > 0) {
						return review.ErrTampered
					}
					return nil
				},
				AuthorizePeer: func(d ndevice.Device) error {
					if d.Mgmt == right && (grant == "neither" || grant == "deploy only") {
						return review.ErrTampered
					}
					return nil
				},
				Dial: func(addr netip.Addr) deploy.Switch {
					dials++
					return fakes[addr]
				},
			})
			if grant == "both" {
				if !rep.OK() || len(fakes[left].written) == 0 || len(fakes[right].written) == 0 {
					t.Fatalf("authorized change failed: %+v", rep)
				}
				return
			}
			if grant == "revoke after checkpoint" {
				if len(fakes[left].checkpts) != 1 {
					t.Fatal("first checkpoint not reached")
				}
			} else if dials != 0 {
				t.Errorf("opened %d sessions with a revoked prerequisite", dials)
			}
			if rep.OK() || len(fakes[left].written) > 0 || len(fakes[right].written) > 0 || rep.StoppedAt != 1 {
				t.Fatalf("revoked vPC dependency: %+v", rep)
			}
		})
	}
}

func TestUnprovenLivePeerLinkPreventsFirstCheckpoint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, old, now string }{
		{"link down", "Po100  up  ", "Po100  down"},
		{"mode mismatch", "Enabled", "Disabled"},
		{"malformed active VLANs", "1,100-101,999", "1,100-101,5000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := bundle(t)
			fakes := switches(t, b)
			first, _ := b.Item(b.Waves[0].Switches[0].Name)
			other, _ := b.Item(first.Member.VPCPeer)
			peer := fakes[other.Plan.Target().Mgmt]
			peer.health["show vpc brief"] = strings.Replace(peer.health["show vpc brief"], tc.old, tc.now, 1)
			report := executeBundle(t, b, fakes)
			if report.OK() || report.StoppedAt != 1 {
				t.Fatal(report)
			}
			for _, sw := range fakes {
				if len(sw.checkpts)+len(sw.written) != 0 {
					t.Fatal("unproven peer reached device checkpoint")
				}
			}
		})
	}
}

func TestWrongVPCBindingStopsBeforeCheckpoint(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	fakes := switches(t, b)
	peer := fakes[b.Items[1].Plan.Target().Mgmt]
	peer.health["show vpc brief"] = strings.Replace(peer.health["show vpc brief"], "10    Po10", "10    Po11", 1)
	report := executeBundle(t, b, fakes)
	if report.OK() || report.StoppedAt != 1 {
		t.Fatalf("accepted swapped binding: %+v", report)
	}
	for _, sw := range fakes {
		if len(sw.checkpts)+len(sw.written) != 0 {
			t.Fatal("an unbound vPC reached the first checkpoint")
		}
	}
}
