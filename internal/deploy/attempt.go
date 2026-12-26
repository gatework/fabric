package deploy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/failure"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
)

// Native operations occupy their own positions in the durable, display-only
// command list. They never enter the script passed to the connector. Both
// the pending index and the contiguous acknowledgement count include them.
const (
	stageCheckpoint apply.Stage = "checkpoint"
	stageSave       apply.Stage = "save"
	stageHealth     apply.Stage = "health"
	stageOpen       apply.Stage = "open"
	stageLease      apply.Stage = "lease"
	saveEntry                   = "[fabric save]"
)

func checkpointEntry(id, name string) string {
	return "[fabric checkpoint " + id + " " + name + "]"
}

// deviceAttempt owns one switch in one wave. The shared command runner
// journals through Write so the final status stays open until the session
// closes and the health and optional startup checks complete.
type deviceAttempt struct {
	item    *review.Item
	id      string
	journal apply.Journal
	now     func() time.Time
	record  apply.Record
	started bool
}

func beginAttempt(ctx context.Context, req Request, it *review.Item) (*deviceAttempt, error) {
	p := it.Plan
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	commands := p.Commands()
	if !digest.Valid() || !p.Baseline().Valid() || len(commands) == 0 {
		return nil, apply.ErrProtocol
	}
	a := &deviceAttempt{item: it, id: req.Attempt, now: req.Now, journal: req.Journal.Execution(p.Meta().ID, p.Target().ID)}
	if a.journal == nil {
		return nil, apply.ErrProtocol
	}
	a.record = apply.Record{Schema: apply.SchemaVersion, Mode: apply.ModeExecute, Status: apply.StatusPlanned, Started: req.Now().UTC(),
		Identity: apply.Identity{Device: p.Target(), PlanID: p.Meta().ID, PlanDigest: digest, Baseline: p.Baseline()}}
	for _, c := range commands {
		a.record.Commands = append(a.record.Commands, c.Display())
	}
	if err := a.persist(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *deviceAttempt) Checkpoint(ctx context.Context, name string, fn func(context.Context) error) error {
	if a.started || a.record.Status != apply.StatusPlanned || name == "" {
		return apply.ErrProtocol
	}
	return a.native(ctx, checkpointEntry(a.id, name), fn)
}

func (a *deviceAttempt) Save(ctx context.Context, fn func(context.Context) error) error {
	if a.record.Status != apply.StatusVerified || saved(a.record) || !a.record.Observed.Valid() || a.record.Acked != len(a.record.Commands) {
		return apply.ErrProtocol
	}
	if err := a.native(ctx, saveEntry, fn); err != nil {
		return err
	}
	a.record.Status = apply.StatusVerified
	return nil
}

// Write translates the shared runner's script-relative progress. The
// checkpoint occupies position zero in a write attempt, absent for a no-op.
func (a *deviceAttempt) Write(ctx context.Context, r apply.Record) error {
	if r.Identity.PlanDigest != a.record.Identity.PlanDigest {
		return apply.ErrProtocol
	}
	offset := len(a.record.Commands) - len(r.Commands)
	if offset < 0 || offset > 1 || !slices.Equal(a.record.Commands[offset:], r.Commands) {
		return apply.ErrProtocol
	}
	if offset == 0 && r.Sent() || offset == 1 && a.record.Acked < 1 {
		return apply.ErrProtocol
	}
	r.Commands = a.record.Commands
	r.Started = a.record.Started
	r.Acked += offset
	if r.Pending != nil {
		r.Pending = new(*r.Pending + offset)
	}
	r.Status, r.Finished = apply.StatusExecuting, time.Time{}
	a.record = r
	return a.persist(ctx)
}

func (a *deviceAttempt) Execute(ctx context.Context, s apply.Session[*device.Config]) (apply.Record, error) {
	if a.started || a.record.Pending != nil {
		return a.record, apply.ErrProtocol
	}
	a.started = true
	if restore, ok := a.item.Plan.Change().(nxos.CheckpointRestore); ok {
		commands := a.item.Plan.Commands()
		if len(commands) != 1 {
			return a.record, apply.ErrProtocol
		}
		s = restoreSession{Session: s, restore: restore, reviewed: commands[0]}
	}
	r, err := apply.Run(ctx, apply.Request[*device.Config]{Plan: a.item.Plan, Session: s, Journal: a, Mode: apply.ModeExecute, Now: a.now})
	if err == nil {
		a.record.Status = r.Status
	}
	return a.record, err
}

func (a *deviceAttempt) Finalize(ctx context.Context, stage apply.Stage, opErr, closeErr error) (apply.Record, error) {
	r := &a.record
	if opErr == nil && closeErr == nil && r.Status != apply.StatusSatisfied && r.Status != apply.StatusVerified {
		opErr = apply.ErrProtocol
	}
	if closeErr != nil && opErr == nil {
		stage = apply.StageClose
	}
	err := errors.Join(opErr, closeErr, ctx.Err())
	if err != nil {
		r.Status = apply.StatusFailed
		if r.Sent() {
			r.Status = apply.StatusUncertain
		}
		if r.Stage == "" {
			r.Stage = stage
		}
		if r.Failure == "" {
			r.Failure = failure.Primary(err)
		}
		if errors.Is(err, change.ErrDrifted) {
			r.Failure = failure.CodeDrifted
		}
	}
	r.Finished = a.now().UTC()
	if saveErr := a.detached(ctx); saveErr != nil {
		r.Unconfirmed = true
		r.Status = apply.StatusUncertain
		r.Stage, r.Failure = apply.StageJournal, failure.CodeStorage
		err = errors.Join(err, saveErr)
	}
	return *r, err
}

func (a *deviceAttempt) persist(ctx context.Context) error {
	if err := a.journal.Write(ctx, a.record); err != nil {
		return failure.Wrap(failure.CodeStorage, "fabric journal", err)
	}
	return nil
}

func (a *deviceAttempt) detached(ctx context.Context) error {
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	return a.persist(persist)
}

func (a *deviceAttempt) native(ctx context.Context, entry string, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	i := a.record.Acked
	a.record.Commands = slices.Insert(slices.Clone(a.record.Commands), i, entry)
	a.record.Status, a.record.Pending = apply.StatusExecuting, &i
	if err := a.persist(ctx); err != nil {
		a.record.Pending = nil
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fn(ctx); err != nil {
		return err
	}
	a.record.Acked, a.record.Pending = i+1, nil
	return a.detached(ctx)
}

// restoreSession sends the approved single operation through the native
// dialogue. It never falls back to a generic command on an unsupported session.
type restoreSession struct {
	apply.Session[*device.Config]
	restore  nxos.CheckpointRestore
	reviewed change.Command
}

func (s restoreSession) Write(ctx context.Context, cmd change.Command) error {
	if cmd != s.reviewed {
		return apply.ErrProtocol
	}
	driver, ok := s.Session.(interface {
		Rollback(ctx context.Context, name string) error
	})
	if !ok {
		return failure.New(failure.CodeUnsupported, "restore")
	}
	return driver.Rollback(ctx, s.restore.Name)
}

func saved(r apply.Record) bool {
	return len(r.Commands) > 0 && r.Commands[len(r.Commands)-1] == saveEntry && r.Acked == len(r.Commands) && r.Pending == nil
}

func checkpointAcked(r apply.Record, name string) bool {
	return name != "" && r.Acked >= 1 && len(r.Commands) > 0 && strings.HasPrefix(r.Commands[0], "[fabric checkpoint ") && strings.HasSuffix(r.Commands[0], " "+name+"]")
}
