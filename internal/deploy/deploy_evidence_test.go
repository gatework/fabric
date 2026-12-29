package deploy_test

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/review"
)

type changingSwitch struct {
	*fakeSwitch
	stage string
}

func (s *changingSwitch) CheckpointFor(ctx context.Context, name string, baseline evidence.Digest, cmds []change.Command, save evidence.Digest) (*device.Config, error) {
	if s.stage == "before checkpoint" {
		s.drift = true
	}
	return s.fakeSwitch.CheckpointFor(ctx, name, baseline, cmds, save)
}

func (s *changingSwitch) Apply(ctx context.Context, run func(context.Context, apply.Session[*device.Config]) error) (error, error) {
	if s.stage == "already satisfied after checkpoint" {
		after, err := plan.Simulate(s.cfg, s.ops)
		if err != nil {
			return err, nil
		}
		after.Fingerprint = string(evidence.DigestString("other writer"))
		s.cfg = after
	}
	opErr, closeErr := s.fakeSwitch.Apply(ctx, run)
	switch s.stage {
	case "before health":
		s.drift = true
	case "new VNI missing":
		s.activated = nil
	case "new VNI wrong domain":
		s.activated[0].Domain = "4092"
	case "VNI down":
		s.health["show nve vni"] = strings.ReplaceAll(s.health["show nve vni"], "Up    CP", "Down  CP")
	case "member lost":
		s.health["show port-channel summary"] = strings.ReplaceAll(s.health["show port-channel summary"], "(P)", "(s)")
	}
	return opErr, closeErr
}

func (s *changingSwitch) Save(ctx context.Context, expected, procedure evidence.Digest) (ops.SaveReceipt, error) {
	if s.stage == "before save" {
		s.drift = true
	}
	return s.fakeSwitch.Save(ctx, expected, procedure)
}

func TestDeployChecksEverySessionAndLiveService(t *testing.T) {
	t.Parallel()
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Switches: leafNames(), SaveProcedure: reviewedSave(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		stage string
		want  deploy.Outcome
	}{
		{"before checkpoint", deploy.OutcomeDrifted},
		{"already satisfied after checkpoint", deploy.OutcomeDrifted},
		{"before health", deploy.OutcomeUncertain},
		{"VNI down", deploy.OutcomeDegraded},
		{"new VNI missing", deploy.OutcomeDegraded},
		{"new VNI wrong domain", deploy.OutcomeDegraded},
		{"member lost", deploy.OutcomeDegraded},
		{"before save", deploy.OutcomeSaveFailed},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			t.Parallel()
			fakes := switches(t, b)
			first, _ := b.Item(b.Waves[0].Switches[0].Name)
			addr := first.Plan.Target().Mgmt
			sw := &changingSwitch{fakeSwitch: fakes[addr], stage: tc.stage}
			rep := deploy.Deploy(t.Context(), deploy.Request{
				Bundle: b, Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
				Dial: func(a netip.Addr) deploy.Switch {
					if a == addr {
						return sw
					}
					return fakes[a]
				},
			})
			if !slices.Equal(outcomes(rep), []deploy.Outcome{tc.want, deploy.OutcomeSkipped}) || sw.saves != 0 {
				t.Fatalf("unsafe deployment: %+v saves=%d", rep, sw.saves)
			}
			if tc.stage == "before checkpoint" && len(sw.checkpts) != 0 || tc.want == deploy.OutcomeDrifted && len(sw.written) != 0 {
				t.Fatalf("pre-write drift reached device: checkpoints=%d writes=%d", len(sw.checkpts), len(sw.written))
			}
		})
	}
}

func TestDeployChecksPeerAndExpiryBetweenWaves(t *testing.T) {
	t.Parallel()
	start := time.Unix(0, 0)
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Switches: leafNames(), Now: start, Change: governance.Record{ExpiresAt: start.Add(time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"prior peer drift", "prior peer lost adjacency", "prior peer lost vPC", "expiry"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			fakes := switches(t, b)
			first, _ := b.Item(b.Waves[0].Switches[0].Name)
			other, _ := b.Item(first.Member.VPCPeer)
			sw := fakes[first.Plan.Target().Mgmt]
			now := start
			st := &leaseStore{leases: map[string]lease.Lease{}, release: func(key string) error {
				if key == first.Mgmt {
					switch stage {
					case "expiry":
						now = start.Add(2 * time.Hour)
					case "prior peer drift":
						sw.drift = true
					case "prior peer lost adjacency":
						sw.losePeer = true
					case "prior peer lost vPC":
						sw.health["show vpc brief"] = strings.Replace(sw.health["show vpc brief"], "peer adjacency formed ok", "peer link is down", 1)
					}
				}
				return nil
			}}
			rep := deploy.Deploy(t.Context(), deploy.Request{
				Bundle: b, Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
				Leases: lease.NewManager(st, nil), Holder: lease.Holder{Tool: "fabric"},
				Now:  func() time.Time { return now },
				Dial: func(a netip.Addr) deploy.Switch { return fakes[a] },
			})
			want := deploy.OutcomeDrifted
			if stage == "expiry" {
				want = deploy.OutcomeSkipped
			}
			if rep.OK() || rep.StoppedAt != 2 || !slices.Equal(outcomes(rep), []deploy.Outcome{deploy.OutcomeVerified, want}) ||
				len(fakes[other.Plan.Target().Mgmt].checkpts) != 0 {
				t.Fatalf("unsafe next wave: %+v", rep)
			}
		})
	}
}

func TestLegacyBundleRequiresBothFreeLegs(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	if _, err := review.Plan(review.PlanRequest{Fleet: f, Switches: []string{f.Switches[0].Name}}); err == nil {
		t.Fatal("accepted legacy vPC creation without observing its peer")
	}
	b := bundle(t)
	fakes := switches(t, b)
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	peer, _ := b.Item(first.Member.VPCPeer)
	fakes[peer.Plan.Target().Mgmt].health["show mac address-table"] += "* 100 5254.00aa.0003 dynamic 0 F F Eth1/20\n"
	rep := executeBundle(t, b, fakes)
	if rep.OK() || rep.StoppedAt != 1 || len(fakes[first.Plan.Target().Mgmt].checkpts) != 0 {
		t.Fatalf("occupied peer leg reached the first checkpoint: %+v", rep)
	}
}

type formingPeer struct {
	*fakeSwitch
	other *fakeSwitch
	stuck bool
}

func (s *formingPeer) Run(ctx context.Context, commands []string) (map[string]string, error) {
	out, err := s.fakeSwitch.Run(ctx, commands)
	if vpc, ok := out["show vpc brief"]; ok && (!s.other.changed || s.stuck) {
		out["show vpc brief"] = strings.Replace(vpc, "peer adjacency formed ok", "peer link is down", 1)
	}
	return out, err
}

func TestNewPeerLinkRequiresBothSidesAfterSecondWave(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Intent.Regions[0].Attachments = nil
	for _, sw := range f.Switches {
		sw.Config.VPC, sw.State.VPC = nil, nil
		sw.Config.Fingerprint = string(evidence.DigestString(sw.Name + " before domain creation"))
		po := sw.Config.Interfaces["port-channel10"]
		po.VPC = 0
		sw.Config.Interfaces["port-channel10"] = po
	}
	b, err := review.Plan(review.PlanRequest{Fleet: f, Switches: leafNames()})
	if err != nil || len(b.Items) != 2 {
		t.Fatalf("review peer-link creation: %v %v", err, b)
	}
	for _, stuck := range []string{"none", b.Waves[0].Switches[0].Name, b.Waves[1].Switches[0].Name} {
		t.Run(stuck, func(t *testing.T) {
			t.Parallel()
			fakes := switches(t, b)
			peers := map[netip.Addr]*formingPeer{}
			for _, sw := range f.Switches {
				it, _ := b.Item(sw.Name)
				other, _ := b.Item(it.Member.VPCPeer)
				fakes[sw.Mgmt].cfg = sw.Config.Clone()
				// This test creates a domain without any server members.
				raw, _, _ := strings.Cut(fakes[sw.Mgmt].health["show vpc brief"], "10    Po10")
				fakes[sw.Mgmt].health["show vpc brief"] = strings.Replace(raw, "configured         : 1", "configured         : 0", 1)
				peers[sw.Mgmt] = &formingPeer{fakes[sw.Mgmt], fakes[other.Plan.Target().Mgmt], stuck == sw.Name}
			}
			rep := deploy.Deploy(t.Context(), deploy.Request{
				Bundle: b, Journal: &memJournal{}, Gate: governance.GateOptions{AckRisk: true},
				Dial: func(a netip.Addr) deploy.Switch { return peers[a] },
			})
			if stuck == "none" {
				if !rep.OK() || rep.Results[0].After.VPCPeerOK || !rep.Results[1].After.VPCPeerOK {
					t.Fatalf("peer-link should form after the second switch: %+v", rep)
				}
			} else if rep.OK() || !slices.Equal(outcomes(rep), []deploy.Outcome{deploy.OutcomeVerified, deploy.OutcomeDegraded}) {
				t.Fatalf("unhealthy peer-link must halt after second wave: %+v", rep)
			}
		})
	}
}
