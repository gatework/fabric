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

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

// ReportPath addresses the domain summary by the shared attempt ID.
func ReportPath(id string) string { return filepath.Join("fabric", id, "report.json") }

// CheckpointPath addresses the pre-write receipt by switch in one attempt.
func CheckpointPath(id, mgmt string) string {
	return filepath.Join("fabric", id, "checkpoints", store.Name(mgmt)+".json")
}

// CheckpointReceipt retains the typed preimage needed to check for collateral changes on a later read.
type CheckpointReceipt struct {
	SwitchResult
	Config *device.Config `json:"configuration"`
}

func readCheckpoint(ctx context.Context, st *store.Store, a *journal.Attempt, it *review.Item) (CheckpointReceipt, error) {
	var cp CheckpointReceipt
	if err := st.ReadJSON(ctx, CheckpointPath(a.ID, it.Mgmt), 0, &cp); err != nil {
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
	if a.Plan != b.ID {
		return rep, review.ErrTampered
	}
	err = st.ReadJSON(ctx, ReportPath(a.ID), 0, &rep)
	if err == nil {
		if rep.Attempt != a.ID || rep.Bundle != a.Plan {
			return rep, review.ErrTampered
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
				if !matchesPlan(a.ID, it, rec) {
					return rep, review.ErrTampered
				}
				r.Record = &rec
				r.Saved = b.Save && saved(rec) && checkpointAcked(rec, r.Checkpoint)
			} else if !errors.Is(err, journal.ErrNotFound) {
				return rep, err
			}
			rep.Results = append(rep.Results, r)
		}
	}
	return rep, nil
}

func matchesPlan(attempt string, it *review.Item, rec apply.Record) bool {
	p := it.Plan
	digest, err := p.Digest()
	id := rec.Identity
	if err != nil || rec.Schema != apply.SchemaVersion || rec.Mode != apply.ModeExecute ||
		id.PlanDigest != digest || id.PlanID != p.Meta().ID || id.Baseline != p.Baseline() ||
		id.Device.ID != p.Target().ID || id.Device.Mgmt != p.Target().Mgmt {
		return false
	}
	if rec.Acked < 0 || rec.Acked > len(rec.Commands) || rec.Pending != nil && (*rec.Pending != rec.Acked || rec.Acked >= len(rec.Commands)) {
		return false
	}
	cmds := rec.Commands
	if len(cmds) > 0 && strings.HasPrefix(cmds[0], "[fabric checkpoint "+attempt+" ") {
		cmds = cmds[1:]
		if len(cmds) > 0 && cmds[len(cmds)-1] == saveEntry {
			cmds = cmds[:len(cmds)-1]
		}
	} else if rec.Sent() {
		return false
	}
	planned := p.Commands()
	if len(cmds) != len(planned) {
		return false
	}
	for i, c := range planned {
		if cmds[i] != c.Display() {
			return false
		}
	}
	return true
}

// The journal is authoritative. The summary must not substitute the
// checkpoint or startup-save receipt of another execution.
func matchesReceipt(attempt string, it *review.Item, r SwitchResult, rec apply.Record) bool {
	reported := r.Record
	return matchesPlan(attempt, it, rec) && !rec.Unconfirmed && reported != nil && !reported.Unconfirmed && matchesPlan(attempt, it, *reported) &&
		reported.Started.Equal(rec.Started) && reported.Status == rec.Status && reported.Observed == rec.Observed &&
		reported.Acked == rec.Acked && reflect.DeepEqual(reported.Pending, rec.Pending) && slices.Equal(reported.Commands, rec.Commands) &&
		r.Saved == saved(rec)
}

// Verification compares a fresh configuration and adjacency set with one execution.
type Verification struct {
	Switch string `json:"switch"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Verify uses read sessions only and never changes the original execution record.
func Verify(ctx context.Context, root string, b *review.Bundle, rep Report, a *journal.Attempt, dial Dialer) ([]Verification, bool) {
	members := make(map[string]SwitchResult, len(rep.Results))
	for _, r := range rep.Results {
		members[r.Switch] = r
	}
	out := make([]Verification, 0, len(b.Items))
	// A reconstructed report may lack a gate decision. Explicit refusals
	// always take precedence, including on interrupted attempts.
	eligible := len(members) == len(rep.Results) && (rep.Decision.Allowed || rep.Interrupted) && len(rep.Decision.Refusals) == 0 &&
		len(rep.Denied) == 0 && len(b.Refused) == 0 && a.Plan == b.ID && rep.Bundle == b.ID && a.ID == rep.Attempt
	ok := eligible && len(b.Items) > 0
	for _, it := range b.Items {
		r, found := members[it.Member.Name]
		v := Verification{Switch: it.Member.Name, Status: "unconfirmed"}
		if !eligible || !found || r.Mgmt != it.Mgmt || r.Before == nil || r.Record == nil {
			v.Detail = "no bound execution evidence"
		} else if err := verifySwitch(ctx, root, b, it, r, a, dial); err != nil {
			v.Detail = err.Error()
		} else {
			v.Status = "verified"
		}
		ok = ok && v.Status == "verified"
		out = append(out, v)
	}
	return out, ok
}

func verifySwitch(ctx context.Context, root string, b *review.Bundle, it *review.Item, r SwitchResult, a *journal.Attempt, dial Dialer) error {
	p := it.Plan
	rec, err := a.Record(ctx, p.Meta().ID, p.Target().ID)
	if err != nil {
		return err
	}
	wrote := rec.Pending != nil && *rec.Pending > 0 || rec.Acked > 1
	if !matchesReceipt(a.ID, it, r, rec) || !wrote && rec.Status != apply.StatusSatisfied || r.Saved && !b.Save {
		return review.ErrTampered
	}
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
	after, err := health(ctx, sw, cfg, it, b)
	if err != nil {
		return err
	}
	if err := verifyHealth(b, it, *before, after); err != nil {
		return err
	}
	if b.Save && wrote && !r.Saved {
		return fmt.Errorf("running configuration verified; startup save unconfirmed")
	}
	return nil
}

func verifyHealth(b *review.Bundle, it *review.Item, before, after rollout.Health) error {
	if lost := healthLoss(it, before, after); len(lost) > 0 {
		return fmt.Errorf("health loss: %v", lost)
	}
	if !after.VPCPeerOK && createsPeerLink(it) {
		if peer, ok := b.Item(it.Member.VPCPeer); ok && createsPeerLink(peer) {
			return fmt.Errorf("vpc peer not established")
		}
	}
	if b.RestoreHealth != nil && len(rollout.Gate(*b.RestoreHealth, after)) > 0 {
		return fmt.Errorf("original checkpoint adjacencies have not recovered")
	}
	return nil
}

// verifiedBefore checks the current configuration and returns the health
// baseline bound to the same execution. A no-op has no native checkpoint.
func verifiedBefore(ctx context.Context, root string, a *journal.Attempt, it *review.Item, r SwitchResult, rec apply.Record, cfg *device.Config) (*rollout.Health, error) {
	if rec.Status == apply.StatusSatisfied && !rec.Sent() {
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
	if r.Checkpoint != cp.Checkpoint || r.CheckpointFingerprint != cp.CheckpointFingerprint || (!checkpointAcked(rec, cp.Checkpoint) || rec.Commands[0] != checkpointEntry(a.ID, cp.Checkpoint)) {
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
	if !matchesPlan(source.ID, it, rec) || rec.Acked < len(p.Commands())+1 || !canRestore(rec, checkpoint) || rec.Commands[0] != checkpointEntry(source.ID, checkpoint) {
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
	if it.Plan.Baseline() != observed || cp.Checkpoint != restore.Name || cp.CheckpointFingerprint != string(restore.Fingerprint) || !reflect.DeepEqual(health, cp.Before) {
		return review.ErrTampered
	}
	return nil
}

// PlanRestore reviews one durable native checkpoint against the configuration currently on the switch.
func PlanRestore(ctx context.Context, root string, source *journal.Attempt, b *review.Bundle, addr netip.Addr, sw Switch, save bool, record governance.Record, now time.Time) (*review.Bundle, error) {
	if source.Plan != b.ID || record.Requester == "" || strings.TrimSpace(record.Requester) != record.Requester {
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
	p, err := change.NewPlan(change.Meta{ID: "restore-" + it.Plan.Meta().ID, Created: now.UTC(), Author: record.Requester}, it.Plan.Target(), cfg, change.Change[*device.Config](restore), plan.Fingerprint)
	if err != nil {
		return nil, err
	}
	item := &review.Item{Member: it.Member, Mgmt: it.Mgmt, PeerMgmt: it.PeerMgmt, Hostname: it.Hostname, Plan: p, Review: p.Commands()[0].Display(), Summary: map[string]int{"restore checkpoint": 1}}
	out := &review.Bundle{Format: review.BundleFormat, Snapshot: b.Snapshot, Intent: b.Intent, Baseline: b.Baseline, RestoreHealth: cp.Before, CreatedAt: now.UTC(), Save: save, Items: []*review.Item{item}, Change: record, Risk: b.Risk, Strategy: rollout.Strategy{WaveSize: 1}}
	out.Waves = rollout.Schedule([]rollout.Member{item.Member}, out.Strategy)
	out.ID, err = review.BundleID(out)
	return out, err
}
