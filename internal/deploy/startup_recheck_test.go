package deploy_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"
)

type driftedStartup struct {
	*fakeSwitch
	calls *int
}

func (s *driftedStartup) VerifyStartup(context.Context, evidence.Digest, evidence.Digest) error {
	*s.calls++
	return errors.New("startup no longer equals saved configuration")
}
func TestStartupAfterAckRecheck(t *testing.T) {
	ctx := t.Context()
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Switches: leafNames(), SaveProcedure: reviewedSave(t)})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := journal.StartAttempt(ctx, st.Root(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	fakes := switches(t, b)
	rep := deploy.Deploy(ctx, deploy.Request{Bundle: b, Attempt: a.ID, Dial: func(addr netip.Addr) deploy.Switch { return fakes[addr] }, Journal: a, Gate: governance.GateOptions{AckRisk: true}, Checkpointed: func(ctx context.Context, cp deploy.CheckpointReceipt) error {
		_, err := st.WriteJSON(ctx, deploy.CheckpointPath(st.Root(), a.ID, cp.Mgmt), cp)
		return err
	}})
	if !rep.OK() {
		t.Fatalf("deployment failed: %+v", rep)
	}
	if _, err := st.WriteJSON(ctx, deploy.ReportPath(st.Root(), a.ID), rep); err != nil {
		t.Fatal(err)
	}
	rep, err = deploy.ReadReport(ctx, st.Root(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		t.Logf("switch=%s initial_saved=%t save_receipt=%+v", r.Switch, r.Saved, r.SaveReceipt)
	}
	checks := 0
	proof, ok := deploy.Verify(ctx, st.Root(), b, rep, a, func(addr netip.Addr) deploy.Switch { return &driftedStartup{fakes[addr], &checks} })
	if ok || checks != len(rep.Results) || len(proof) != checks {
		t.Fatalf("accepted stale startup: %t checks=%d %+v", ok, checks, proof)
	}
	for _, v := range proof {
		if v.Running != "verified" || v.Health != "verified" || v.Startup != "not_verified" || v.Status != "unconfirmed" {
			t.Fatalf("incorrect independent checks: %+v", v)
		}
	}
}
