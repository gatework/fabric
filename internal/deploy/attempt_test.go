package deploy_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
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
		if ok || len(proofs) != 2 || proofs[0].Running != "verified" || proofs[0].Health != "verified" || proofs[0].Startup != "not_verified" || proofs[0].Status == "verified" {
			t.Fatalf("historical save acknowledgement replaced independent readback: %+v", proofs)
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

type startupSwitch struct {
	*fakeSwitch
	digest, procedure evidence.Digest
}

func (s startupSwitch) VerifyStartup(_ context.Context, observed, procedure evidence.Digest) error {
	if observed != s.digest || procedure != s.procedure {
		return errLink
	}
	return nil
}

// Subtests share the first attempt and advance the same pair of devices.
func TestUnconfirmedSaveBlocksLaterWavesAndConflictingSummary(t *testing.T) {
	ctx := t.Context()
	b, err := review.Plan(review.PlanRequest{
		Fleet: fleet(t), Switches: leafNames(), Strategy: rollout.Strategy{NoCanary: true},
		SaveProcedure: reviewedSave(t), Now: time.Unix(0, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	fakes := switches(t, b)
	dial := func(addr netip.Addr) deploy.Switch { return fakes[addr] }
	it, _ := b.Item(b.Waves[0].Switches[0].Name)
	peer, _ := b.Item(b.Waves[1].Switches[0].Name)
	first, second := fakes[it.Plan.Target().Mgmt], fakes[peer.Plan.Target().Mgmt]
	root := t.TempDir()
	st, err := store.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T) (deploy.Report, *journal.Attempt) {
		t.Helper()
		a, err := journal.StartAttempt(ctx, root, b.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		rep := deploy.Deploy(ctx, deploy.Request{
			Bundle: b, Dial: dial, Attempt: a.ID, Journal: a,
			Gate: governance.GateOptions{AckRisk: true},
			Now:  func() time.Time { return time.Unix(0, 0) },
			Checkpointed: func(ctx context.Context, cp deploy.CheckpointReceipt) error {
				_, err := st.WriteJSON(ctx, deploy.CheckpointPath(st.Root(), a.ID, cp.Mgmt), cp)
				return err
			},
		})
		return rep, a
	}

	first.saveErr = errLink
	rep, attempt := run(t)
	if len(rep.Results) != 2 || rep.Results[0].Outcome != deploy.OutcomeSaveFailed ||
		rep.Results[1].Outcome != deploy.OutcomeSkipped || first.saves != 1 ||
		rep.Results[0].SaveReceipt == nil || !rep.Results[0].SaveReceipt.Uncertain {
		t.Fatalf("expected missing save confirmation on the first leaf, got %+v", rep)
	}

	t.Run("no startup evidence", func(t *testing.T) {
		// A human starts a new attempt. The running state already satisfies
		// the plan but the previous write has no confirmed startup copy.
		first.saveErr = nil
		next, a := run(t)
		proof, ok := deploy.Verify(ctx, root, b, next, a, dial)
		if next.OK() || ok || first.saves != 1 || len(second.written) > 0 || next.StoppedAt != 1 ||
			next.Results[0].Outcome != deploy.OutcomeSaveFailed || next.Results[1].Outcome != deploy.OutcomeSkipped ||
			proof[0].Status != "unconfirmed" || proof[0].Detail != "running configuration verified; startup save unconfirmed" {
			t.Fatalf("unconfirmed startup: outcomes=%v, second commands=%d, verify=%+v", outcomes(next), len(second.written), proof)
		}
		rec, err := a.Record(ctx, it.Plan.Meta().ID, it.Plan.Target().ID)
		if err != nil || rec.Sent() || rec.Status != apply.StatusFailed || rec.Stage != apply.StageSave ||
			rec.Failure != failure.CodeUnconfirmed || rec.Observed != rep.Results[0].Record.Observed ||
			rec.SaveReceipt == nil || *rec.SaveReceipt != (apply.SaveReceipt{}) {
			t.Fatalf("lost startup evidence: %+v, %v", rec, err)
		}
		if _, err := st.WriteJSON(ctx, deploy.ReportPath(st.Root(), a.ID), next); err != nil {
			t.Fatal(err)
		}
		if got, err := deploy.ReadReport(ctx, root, a, b); err != nil || got.OK() {
			t.Fatalf("unconfirmed readback could not be reviewed: %+v, %v", got, err)
		}
	})

	t.Run("summary contradicts journal", func(t *testing.T) {
		for name, change := range map[string]func(*deploy.SwitchResult){
			"saved": func(r *deploy.SwitchResult) {
				r.Saved, r.Outcome = true, deploy.OutcomeVerified
				r.SaveReceipt.Confirmed, r.SaveReceipt.Uncertain = true, false
			},
			"outcome":            func(r *deploy.SwitchResult) { r.Outcome = deploy.OutcomeVerified },
			"receipt":            func(r *deploy.SwitchResult) { r.SaveReceipt.StartupVerified = true },
			"identity":           func(r *deploy.SwitchResult) { r.Mgmt = peer.Mgmt },
			"missing record":     func(r *deploy.SwitchResult) { r.Record = nil },
			"omitted checkpoint": func(r *deploy.SwitchResult) { r.Checkpoint, r.CheckpointFingerprint = "", "" },
			"foreign checkpoint": func(r *deploy.SwitchResult) { r.Checkpoint = "foreign" },
		} {
			t.Run(name, func(t *testing.T) {
				other := rep
				other.Results = append([]deploy.SwitchResult(nil), rep.Results...)
				r := &other.Results[0]
				r.SaveReceipt = r.Record.Clone().SaveReceipt
				change(r)
				if _, err := st.WriteJSON(ctx, deploy.ReportPath(st.Root(), attempt.ID), other); err != nil {
					t.Fatal(err)
				}
				if got, err := deploy.ReadReport(ctx, root, attempt, b); !errors.Is(err, review.ErrTampered) || len(got.Results) != 0 {
					t.Fatalf("invalid summary exposed: %+v, %v", got, err)
				}
			})
		}
	})

	t.Run("independent readback", func(t *testing.T) {
		sw := startupSwitch{first, rep.Results[0].Record.Observed, it.SaveProcedure}
		dial = func(addr netip.Addr) deploy.Switch {
			if addr == it.Plan.Target().Mgmt {
				return sw
			}
			return fakes[addr]
		}
		next, a := run(t)
		if !next.OK() || first.saves != 1 || len(first.checkpts) != 1 || second.saves != 1 {
			t.Fatalf("independent confirmation not honored: %+v", next)
		}
		if _, err := st.WriteJSON(ctx, deploy.ReportPath(st.Root(), a.ID), next); err != nil {
			t.Fatal(err)
		}
		got, err := deploy.ReadReport(ctx, root, a, b)
		if err != nil {
			t.Fatal(err)
		}
		r := got.Results[0]
		if r.Saved || r.Record.Sent() || r.Record.Status != apply.StatusSatisfied || r.Record.Observed != sw.digest ||
			r.SaveReceipt == nil || *r.SaveReceipt != (apply.SaveReceipt{StartupVerified: true}) {
			t.Fatalf("readback is not a device save: %+v", r)
		}
		other, _ := b.Item(got.Results[1].Switch)
		checked := func(addr netip.Addr) deploy.Switch {
			if addr == other.Plan.Target().Mgmt {
				return startupSwitch{second, got.Results[1].Record.Observed, other.SaveProcedure}
			}
			return dial(addr)
		}
		if proof, ok := deploy.Verify(ctx, root, b, got, a, checked); !ok {
			t.Fatalf("matching startup: %v", proof)
		}
		sw.digest = evidence.DigestString("different startup")
		if proof, ok := deploy.Verify(ctx, root, b, got, a, checked); ok || proof[0].Status == "verified" {
			t.Fatalf("stale startup evidence accepted: %v", proof)
		}
	})
}
