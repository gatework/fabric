package deploy_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/review"
)

type failSaveAck struct {
	apply.Journal
	steps  int
	failed bool
}

func (j *failSaveAck) Execution(_, _ string) apply.Journal { return j }

func (j *failSaveAck) Write(ctx context.Context, r apply.Record) error {
	// Lose only the first write of the save acknowledgement. The final
	// record must still reach the real journal without another device save.
	if !j.failed && r.Status == apply.StatusExecuting && r.Pending == nil && r.Acked == j.steps {
		j.failed = true
		return errors.New("save acknowledgement storage unavailable")
	}
	return j.Journal.Write(ctx, r)
}

func TestFinalizePreservesAcknowledgedSaveAfterJournalFailure(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Save: true})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := journal.StartAttempt(ctx, st.Root(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	j := &failSaveAck{
		Journal: a.Execution(first.Plan.Meta().ID, first.Plan.Target().ID),
		steps:   len(first.Plan.Commands()) + 2, // checkpoint, script, save
	}
	fakes := switches(t, b)
	dial := func(addr netip.Addr) deploy.Switch { return fakes[addr] }
	rep := deploy.Deploy(ctx, deploy.Request{
		Bundle: b, Attempt: a.ID, Dial: dial, Journal: j, Gate: governance.GateOptions{AckRisk: true},
		Checkpointed: func(ctx context.Context, cp deploy.CheckpointReceipt) error {
			_, err := st.WriteJSON(ctx, deploy.CheckpointPath(a.ID, cp.Mgmt), cp)
			return err
		},
	})
	if !j.failed || rep.OK() || rep.StoppedAt != 1 || len(rep.Results) != 2 || rep.Results[1].Outcome != deploy.OutcomeSkipped {
		t.Fatalf("save journal failure did not stop subsequent waves: %+v", rep)
	}
	recovered, err := deploy.ReadReport(ctx, st.Root(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, report := range []deploy.Report{rep, recovered} {
		r := report.Results[0]
		if !r.Saved || r.Record == nil || r.Record.Acked != j.steps || r.Record.Pending != nil || r.Record.Unconfirmed {
			t.Fatalf("lost durable save acknowledgement: %+v", r)
		}
		proofs, ok := deploy.Verify(ctx, st.Root(), b, report, a, dial)
		if ok || len(proofs) != 2 || proofs[0].Status != "verified" {
			t.Fatalf("expected only the first switch to verify: %+v", proofs)
		}
	}
	if got := fakes[first.Plan.Target().Mgmt].saves; got != 1 {
		t.Fatalf("device saves = %d, want exactly one", got)
	}
}
