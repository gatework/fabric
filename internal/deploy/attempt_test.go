package deploy_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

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
	if !j.failed && len(r.Steps) == 2 && r.Steps[1].Stage == apply.StageSave && r.Steps[1].Acked {
		j.failed = true
		return errors.New("save acknowledgement storage unavailable")
	}
	return j.Journal.Write(ctx, r)
}

func TestFinalizePreservesAcknowledgedSaveAfterJournalFailure(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b, err := review.Plan(review.PlanRequest{Fleet: fleet(t), Switches: leafNames(), SaveProcedure: reviewedSave(t)})
	if err != nil {
		t.Fatal(err)
	}
	first, _ := b.Item(b.Waves[0].Switches[0].Name)
	st, err := store.Open(filepath.Join(t.TempDir(), "environments", "lab", "data", "changes", "fabric"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := journal.StartAttempt(ctx, st.Root(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	j := &failSaveAck{
		Journal: a.Execution(first.Plan.Meta().ID, first.Plan.Target().ID),
		steps:   len(first.Plan.Commands()),
	}
	fakes := switches(t, b)
	dial := func(addr netip.Addr) deploy.Switch { return fakes[addr] }
	rep := deploy.Deploy(ctx, deploy.Request{
		Bundle: b, Attempt: a.ID, Dial: dial, Journal: j, Gate: governance.GateOptions{AckRisk: true},
		Checkpointed: func(ctx context.Context, cp deploy.CheckpointReceipt) error {
			_, err := st.WriteJSON(ctx, deploy.CheckpointPath(st.Root(), a.ID, cp.Mgmt), cp)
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
	// A checkpoint copied from another execution must not be joined to
	// the current journal when rebuilding a missing summary.
	var cp deploy.CheckpointReceipt
	if got := deploy.ReportPath(st.Root(), a.ID); got != filepath.Join("attempts", a.ID, "report.json") {
		t.Fatal(got)
	}
	path := filepath.Join("attempts", a.ID, "checkpoints", store.Name(first.Mgmt)+".json")
	if err := st.ReadJSON(ctx, path, 0, &cp); err != nil {
		t.Fatal(err)
	}
	cp.Checkpoint = "fabric-foreign-20260101T000000"
	if _, err := st.WriteJSON(ctx, path, cp); err != nil {
		t.Fatal(err)
	}
	if _, err := deploy.ReadReport(ctx, st.Root(), a, b); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("foreign checkpoint accepted: %v", err)
	}
	if got := fakes[first.Plan.Target().Mgmt].saves; got != 1 {
		t.Fatalf("device saves = %d, want exactly one", got)
	}
}
