package deploy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

// ReportPath addresses the domain summary by the shared attempt ID.
func ReportPath(root, id string) string {
	return filepath.Join(store.AttemptDir(root, "fabric", id, "fabric"), "report.json")
}

// CheckpointPath addresses the pre-write receipt by switch in one attempt.
func CheckpointPath(root, id, mgmt string) string {
	return filepath.Join(store.AttemptDir(root, "fabric", id, "fabric"), "checkpoints", store.Name(mgmt)+".json")
}

// CheckpointReceipt retains the typed preimage needed to check for collateral changes on a later read.
type CheckpointReceipt struct {
	SwitchResult
	Config *device.Config `json:"configuration"`
}

func readCheckpoint(ctx context.Context, st *store.Store, a *journal.Attempt, it *review.Item) (CheckpointReceipt, error) {
	var cp CheckpointReceipt
	if err := st.ReadJSON(ctx, CheckpointPath(st.Root(), a.ID, it.Mgmt), 0, &cp); err != nil {
		return cp, err
	}
	if cp.Switch != it.Member.Name || cp.Mgmt != it.Mgmt || cp.Before == nil || cp.Config == nil || cp.CheckpointFingerprint != cp.Config.Fingerprint || plan.Fingerprint(cp.Config) != it.Plan.Baseline() {
		return cp, review.ErrTampered
	}
	return cp, nil
}

// ReadReport also exposes receipts from an execution interrupted before the summary was written.
func ReadReport(ctx context.Context, root string, a *journal.Attempt, b *review.Bundle) (Report, error) {
	var rep Report
	st, err := store.OpenExisting(root)
	if err != nil {
		return rep, err
	}
	if a == nil || b == nil || a.Plan != b.ID {
		return rep, review.ErrTampered
	}
	err = st.ReadJSON(ctx, ReportPath(st.Root(), a.ID), 0, &rep)
	if err == nil {
		if err := validateReport(ctx, a, b, rep); err != nil {
			return Report{}, err
		}
		return rep, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return rep, err
	}
	rep = Report{Attempt: a.ID, Bundle: b.ID, Change: b.Change, Risk: b.Risk, Interrupted: true}
	for _, w := range b.Waves {
		for _, m := range w.Switches {
			it, _ := b.Item(m.Name)
			r := SwitchResult{Switch: m.Name, Mgmt: it.Mgmt}
			cp, err := readCheckpoint(ctx, st, a, it)
			if err == nil {
				r = cp.SwitchResult
			} else if !errors.Is(err, store.ErrNotFound) {
				return rep, err
			}
			r.Wave, r.Outcome = w.Index, OutcomeUncertain
			rec, err := a.Record(ctx, it.Plan.Meta().ID, it.Plan.Target().ID)
			if err == nil {
				if !matchesPlan(a.ID, it, rec) || r.Checkpoint != "" && !checkpointAcked(rec, r.Checkpoint) {
					return rep, review.ErrTampered
				}
				r.Record = &rec
				r.SaveReceipt = rec.Clone().SaveReceipt
				r.Saved = b.Save && !rec.Unconfirmed && saved(rec) && checkpointAcked(rec, r.Checkpoint)
			} else if !errors.Is(err, journal.ErrNotFound) {
				return rep, err
			}
			rep.Results = append(rep.Results, r)
		}
	}
	return rep, nil
}

// A completed summary is a projection of the per-device journal. Check every
// member before showing any result, including a claimed skip or refusal.
func validateReport(ctx context.Context, a *journal.Attempt, b *review.Bundle, rep Report) error {
	if rep.Attempt != a.ID || rep.Bundle != a.Plan {
		return review.ErrTampered
	}
	refused := !rep.Decision.Allowed || len(rep.Denied) > 0
	if refused && len(rep.Results) != 0 || !refused && len(rep.Results) != len(b.Items) {
		return review.ErrTampered
	}
	results := make(map[string]SwitchResult, len(rep.Results))
	for _, r := range rep.Results {
		results[r.Switch] = r
	}
	items := b.IndexItems()
	for _, w := range b.Waves {
		for _, member := range w.Switches {
			it := items[member.Name]
			r, found := results[member.Name]
			if it == nil || !refused && (!found || r.Mgmt != it.Mgmt || r.Wave != w.Index) {
				return review.ErrTampered
			}
			if err := validateMember(ctx, a, it, r, refused); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateMember(ctx context.Context, a *journal.Attempt, it *review.Item, r SwitchResult, refused bool) error {
	rec, err := a.Record(ctx, it.Plan.Meta().ID, it.Plan.Target().ID)
	if errors.Is(err, journal.ErrNotFound) {
		// A gate, lease or preflight can fail before Begin.
		if refused || withoutExecution(r) {
			return nil
		}
		return review.ErrTampered
	}
	if err != nil {
		return err
	}
	if refused || !matchesReceipt(a.ID, it, r, rec) {
		return review.ErrTampered
	}
	return nil
}

func withoutExecution(r SwitchResult) bool {
	return (r.Outcome == OutcomeSkipped || r.Outcome == OutcomeFailed || r.Outcome == OutcomeUncertain) &&
		r.Record == nil && r.SaveReceipt == nil && !r.Saved && r.Checkpoint == "" && r.CheckpointFingerprint == ""
}

func samePlanTarget(it *review.Item, d ndevice.Device) bool {
	target := it.Plan.Target()
	return d.ID == target.ID && d.Name == target.Name && d.Mgmt == target.Mgmt && d.Platform == target.Platform && d.Labels["view"] == target.Labels["view"]
}

// Native steps are journal entries, never CLI text. A sent command or a
// restore must follow the acknowledged checkpoint of this execution.
func executionSteps(attempt, restore string, rec apply.Record) bool {
	if !rec.Sent() {
		return true
	}
	if attempt == "" || len(rec.Steps) == 0 || rec.Steps[0].Stage != apply.StageCheckpoint {
		return false
	}
	cp := rec.Steps[0]
	stamp, ok := strings.CutPrefix(cp.Name, "fabric-"+attempt[:min(len(attempt), 12)]+"-")
	if _, err := time.Parse("20060102T150405", stamp); !ok || err != nil {
		return false
	}
	rest := rec.Steps[1:]
	if !cp.Acked {
		return len(rest) == 0 && rec.Acked == 0 && rec.Pending == nil
	}
	if restore != "" && len(rest) > 0 {
		if rest[0].Stage != apply.StageRestore || rest[0].Name != restore || !rest[0].Acked && len(rest) > 1 {
			return false
		}
		rest = rest[1:]
	}
	return len(rest) == 0 || len(rest) == 1 && rest[0].Stage == apply.StageSave && rest[0].Name == "" &&
		rec.Acked == len(rec.Commands) && rec.Pending == nil
}

func matchesPlan(attempt string, it *review.Item, rec apply.Record) bool {
	p := it.Plan
	digest, err := p.Digest()
	id := rec.Identity
	commands := p.Commands()
	restore, restoring := p.Change().(nxos.CheckpointRestore)
	if restoring {
		// Native rollback is a journaled step, not a CLI command.
		commands = nil
	}
	if len(commands) != len(rec.Commands) || rec.Acked < 0 || rec.Acked > len(commands) || rec.Pending != nil && (*rec.Pending != rec.Acked || *rec.Pending >= len(commands)) {
		return false
	}
	if rec.Status == apply.StatusVerified && (rec.Acked != len(commands) || rec.Pending != nil) {
		return false
	}
	for i, c := range commands {
		if rec.Commands[i] != c.Display() {
			return false
		}
	}
	return err == nil && rec.Schema == apply.SchemaVersion && rec.Mode == apply.ModeExecute &&
		id.Attempt != "" && id.PlanDigest == digest && id.PlanID == p.Meta().ID && id.Baseline == p.Baseline() &&
		samePlanTarget(it, id.Device) && executionSteps(attempt, restore.Name, rec)
}

func saved(rec apply.Record) bool {
	r := rec.SaveReceipt
	return r != nil && r.Attempted && r.Sent && r.Confirmed && !r.Uncertain && slices.Contains(rec.Steps, apply.Step{Stage: apply.StageSave, Acked: true})
}

func startupVerified(rec apply.Record) bool {
	return !rec.Sent() && rec.Status == apply.StatusSatisfied && rec.Observed.Valid() &&
		rec.SaveReceipt != nil && *rec.SaveReceipt == (apply.SaveReceipt{StartupVerified: true})
}

func wroteConfiguration(rec apply.Record) bool {
	return rec.Pending != nil || rec.Acked > 0 || slices.ContainsFunc(rec.Steps, func(step apply.Step) bool {
		return step.Stage == apply.StageRestore
	})
}

func checkpointAcked(rec apply.Record, checkpoint string) bool {
	return checkpoint != "" && slices.Contains(rec.Steps, apply.Step{Stage: apply.StageCheckpoint, Name: checkpoint, Acked: true})
}

// The journal is authoritative. The summary must not substitute the
// checkpoint or startup-save receipt of another execution.
func matchesReceipt(attempt string, it *review.Item, r SwitchResult, rec apply.Record) bool {
	reported := r.Record
	if r.Outcome == OutcomeSkipped || it.SaveProcedure == "" && rec.SaveReceipt != nil {
		return false
	}
	if r.Outcome == OutcomeVerified {
		if rec.Status != apply.StatusVerified && rec.Status != apply.StatusSatisfied {
			return false
		}
		if it.SaveProcedure != "" && !saved(rec) && !startupVerified(rec) {
			return false
		}
	}
	if wroteConfiguration(rec) || r.Checkpoint != "" || r.CheckpointFingerprint != "" {
		if !checkpointAcked(rec, r.Checkpoint) || r.CheckpointFingerprint != string(it.Plan.Baseline()) {
			return false
		}
	}
	return matchesPlan(attempt, it, rec) && !rec.Unconfirmed && reported != nil && !reported.Unconfirmed && matchesPlan(attempt, it, *reported) &&
		reported.Started.Equal(rec.Started) && reported.Finished.Equal(rec.Finished) &&
		reported.Stage == rec.Stage && reported.Failure == rec.Failure && slices.Equal(reported.Diagnostics, rec.Diagnostics) &&
		reported.Identity.Attempt == rec.Identity.Attempt && reported.Status == rec.Status && reported.Observed == rec.Observed &&
		reported.Acked == rec.Acked && reflect.DeepEqual(reported.Pending, rec.Pending) && slices.Equal(reported.Commands, rec.Commands) &&
		reflect.DeepEqual(reported.SaveReceipt, rec.SaveReceipt) && reflect.DeepEqual(r.SaveReceipt, rec.SaveReceipt) &&
		r.Saved == saved(rec) && slices.Equal(reported.Steps, rec.Steps)
}

// Verification compares a fresh configuration and adjacency set with one execution.
type Verification struct {
	Execution Outcome `json:"execution,omitempty"`
	Running   string  `json:"running"`
	Health    string  `json:"health"`
	Startup   string  `json:"startup"`
	Switch    string  `json:"switch"`
	Status    string  `json:"status"`
	Detail    string  `json:"detail,omitempty"`
}

// Verify uses read sessions only and never changes the original execution record.
func Verify(ctx context.Context, root string, b *review.Bundle, rep Report, a *journal.Attempt, dial Dialer) ([]Verification, bool) {
	if a == nil || b.Validate() != nil {
		return nil, false
	}
	members := make(map[string]SwitchResult, len(rep.Results))
	for _, r := range rep.Results {
		members[r.Switch] = r
	}
	out := make([]Verification, 0, len(b.Items))
	// A reconstructed report may lack a gate decision. Explicit refusals
	// always take precedence, including on interrupted attempts.
	eligible := len(members) == len(rep.Results) && len(members) == len(b.Items) && (rep.Decision.Allowed || rep.Interrupted) && len(rep.Decision.Refusals) == 0 &&
		len(rep.Denied) == 0 && len(b.Refused) == 0 && a.Plan == b.ID && rep.Bundle == b.ID && a.ID == rep.Attempt
	ok := eligible && len(b.Items) > 0
	for _, it := range b.Items {
		r, found := members[it.Member.Name]
		v := Verification{Switch: it.Member.Name, Status: "unconfirmed", Running: "not_verified", Health: "not_verified", Startup: "not_requested"}
		if b.Save {
			v.Startup = "not_verified"
		}
		if !eligible || !found || r.Mgmt != it.Mgmt || r.Before == nil || r.Record == nil {
			v.Detail = "no bound execution evidence"
		} else if err := verifySwitch(ctx, root, b, it, r, a, dial, &v); err != nil {
			v.Detail = err.Error()
		} else {
			v.Status = "verified"
		}
		ok = ok && v.Status == "verified"
		out = append(out, v)
	}
	return out, ok
}

func verifySwitch(ctx context.Context, root string, b *review.Bundle, it *review.Item, r SwitchResult, a *journal.Attempt, dial Dialer, v *Verification) error {
	p := it.Plan
	rec, err := a.Record(ctx, p.Meta().ID, p.Target().ID)
	if err != nil {
		return err
	}
	if !matchesReceipt(a.ID, it, r, rec) || !wroteConfiguration(rec) && !runningSatisfied(rec) || r.Saved && !b.Save {
		return review.ErrTampered
	}
	v.Execution = r.Outcome
	addr, err := netip.ParseAddr(it.Mgmt)
	if err != nil {
		return err
	}
	sw := dial(addr)
	cfg, err := sw.Read(ctx)
	if err != nil {
		return err
	}
	if cfg == nil || !it.MatchesHostname(cfg.Hostname) {
		return review.ErrTampered
	}
	before, err := verifiedBefore(ctx, root, a, it, r, rec, cfg)
	if err != nil {
		return err
	}
	if rec.Observed.Valid() && cfg.Fingerprint != string(rec.Observed) {
		return fmt.Errorf("configuration changed since recorded readback")
	}
	v.Running = "verified"
	after, err := health(ctx, sw, cfg, it, b)
	if err != nil {
		return err
	}
	if err := verifyHealth(b, it, *before, after, cfg); err != nil {
		return err
	}
	v.Health = "verified"
	// A past save ACK describes the execution, not today's startup contents.
	// A read-only check never changes the original execution receipt.
	if b.Save {
		if !startupMatches(ctx, sw, rec.Observed, it.SaveProcedure) {
			return fmt.Errorf("running configuration verified; startup save unconfirmed")
		}
		v.Startup = "verified"
	}
	return nil
}

func verifyHealth(b *review.Bundle, it *review.Item, before, after rollout.Health, cfg *device.Config) error {
	if lost := healthLosses(b, it, before, after, cfg); len(lost) > 0 {
		return fmt.Errorf("health loss: %v", lost)
	}
	if !after.VPCPeerOK && createsPeerLink(it) {
		if peer, ok := b.Item(it.Member.VPCPeer); ok && createsPeerLink(peer) {
			return fmt.Errorf("vpc peer not established")
		}
	}
	return nil
}

// A failed read-only startup comparison still proves the running state
// satisfied the plan. It authorizes no writes and can be rechecked later.
func runningSatisfied(rec apply.Record) bool {
	return !rec.Sent() && (rec.Status == apply.StatusSatisfied ||
		rec.Status == apply.StatusFailed && rec.Stage == apply.StageSave && rec.Failure == failure.CodeUnconfirmed &&
			rec.Observed.Valid() && rec.SaveReceipt != nil && *rec.SaveReceipt == (apply.SaveReceipt{}))
}

// verifiedBefore checks the current configuration and returns the health
// baseline bound to the same execution. A no-op has no native checkpoint.
func verifiedBefore(ctx context.Context, root string, a *journal.Attempt, it *review.Item, r SwitchResult, rec apply.Record, cfg *device.Config) (*rollout.Health, error) {
	if runningSatisfied(rec) {
		if ready, err := it.Plan.Precheck(cfg); err != nil || ready != change.Satisfied {
			return nil, change.ErrUnverified
		}
		return r.Before, nil
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	cp, err := readCheckpoint(ctx, st, a, it)
	if err != nil {
		return nil, err
	}
	if r.Checkpoint != cp.Checkpoint || r.CheckpointFingerprint != cp.CheckpointFingerprint || !checkpointAcked(rec, cp.Checkpoint) {
		return nil, review.ErrTampered
	}
	if _, err := it.Plan.Verify(cp.Config, cfg); err != nil {
		return nil, err
	}
	return cp.Before, nil
}

// restoreSource requires the durable command and checkpoint acknowledgements
// and the verified readback of the precise source attempt.
func restoreSource(ctx context.Context, source *journal.Attempt, it *review.Item, checkpoint string) (evidence.Digest, error) {
	p := it.Plan
	if _, nested := p.Change().(nxos.CheckpointRestore); nested {
		return "", review.ErrTampered
	}
	rec, err := source.Record(ctx, p.Meta().ID, p.Target().ID)
	if err != nil {
		return "", err
	}
	if !matchesPlan(source.ID, it, rec) || rec.Acked != len(p.Commands()) || !canRestore(rec, checkpoint) {
		return "", review.ErrTampered
	}
	return rec.Observed, nil
}

func canRestore(rec apply.Record, checkpoint string) bool {
	return !rec.Unconfirmed && !rec.Finished.IsZero() && rec.Observed.Valid() &&
		(rec.Status == apply.StatusVerified || rec.Status == apply.StatusUncertain) &&
		rec.Pending == nil && rec.Acked > 0 && rec.Acked == len(rec.Commands) && checkpointAcked(rec, checkpoint)
}

// CanPlanRestore reports whether the recorded write and checkpoint support
// a recovery plan. Planning also checks the current device and durable ledger.
func (r SwitchResult) CanPlanRestore() bool {
	return r.Record != nil && canRestore(*r.Record, r.Checkpoint)
}

// CheckRestore rebinds the reviewed rollback to the source checkpoint and its original topology.
func CheckRestore(ctx context.Context, root string, source *journal.Attempt, b *review.Bundle, it *review.Item, health *rollout.Health) error {
	restore, ok := it.Plan.Change().(nxos.CheckpointRestore)
	if !ok || source.ID != restore.Source || source.Plan != string(restore.Plan) || b.ID != source.Plan {
		return review.ErrTampered
	}
	original, ok := b.Item(it.Member.Name)
	if !ok || original.Mgmt != it.Mgmt || original.Member != it.Member || original.Hostname != it.Hostname || original.PeerMgmt != it.PeerMgmt {
		return review.ErrTampered
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	cp, err := readCheckpoint(ctx, st, source, original)
	if err != nil {
		return err
	}
	observed, err := restoreSource(ctx, source, original, cp.Checkpoint)
	if err != nil {
		return err
	}
	inverse := rollout.Transition{Added: original.Services.Removed, Removed: original.Services.Added}
	if !reflect.DeepEqual(it.Services, inverse) || it.Plan.Baseline() != observed || cp.Checkpoint != restore.Name || cp.CheckpointFingerprint != string(restore.Fingerprint) || !reflect.DeepEqual(health, cp.Before) {
		return review.ErrTampered
	}
	return nil
}

// PlanRestore reviews one durable native checkpoint against the configuration currently on the switch.
func PlanRestore(ctx context.Context, root string, source *journal.Attempt, b *review.Bundle, addr netip.Addr, sw Switch, procedure evidence.Digest, record governance.Record, now time.Time) (*review.Bundle, error) {
	if procedure != "" && !procedure.Valid() || source.Plan != b.ID || record.Requester == "" || strings.TrimSpace(record.Requester) != record.Requester {
		return nil, review.ErrTampered
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	var it *review.Item
	for _, member := range b.Items {
		if member.Mgmt == addr.String() {
			it = member
			break
		}
	}
	if it == nil {
		return nil, review.ErrTampered
	}
	cp, err := readCheckpoint(ctx, st, source, it)
	if err != nil {
		return nil, err
	}
	observed, err := restoreSource(ctx, source, it, cp.Checkpoint)
	if err != nil {
		return nil, err
	}
	restore := nxos.CheckpointRestore{Source: source.ID, Plan: evidence.Digest(b.ID), Name: cp.Checkpoint, Fingerprint: evidence.Digest(cp.CheckpointFingerprint)}
	if err := restore.Validate(); err != nil {
		return nil, err
	}
	cfg, err := sw.Read(ctx)
	if err != nil {
		return nil, err
	}
	if cfg == nil || !it.MatchesHostname(cfg.Hostname) || plan.Fingerprint(cfg) != observed {
		return nil, review.ErrTampered
	}
	codec, err := change.NewCodec(plan.Fingerprint, change.DecodeAs[*device.Config, nxos.CheckpointRestore](nxos.KindRestore))
	if err != nil {
		return nil, err
	}
	p, err := codec.NewPlan(change.Meta{ID: "restore-" + it.Plan.Meta().ID, Created: now.UTC(), Author: record.Requester}, it.Plan.Target(), cfg, restore)
	if err != nil {
		return nil, err
	}
	services, err := rollout.Between(cfg, cp.Config)
	if err != nil {
		return nil, err
	}
	item := &review.Item{Services: services, SaveProcedure: procedure, Member: it.Member, Mgmt: it.Mgmt, PeerMgmt: it.PeerMgmt, Hostname: it.Hostname, Plan: p, Review: p.Commands()[0].Display(), Summary: map[string]int{"restore checkpoint": 1}}
	out := &review.Bundle{Format: review.BundleFormat, Environment: b.Environment, Generation: b.Generation, ExecutionOwner: b.ExecutionOwner, Snapshot: b.Snapshot, Intent: b.Intent, Baseline: b.Baseline, RestoreHealth: cp.Before, CreatedAt: now.UTC(), Save: procedure != "", Items: []*review.Item{item}, Change: record, Risk: b.Risk, Strategy: rollout.Strategy{WaveSize: 1}}
	out.Waves = rollout.Schedule([]rollout.Member{item.Member}, out.Strategy)
	out.ID, err = review.BundleID(out)
	return out, err
}
