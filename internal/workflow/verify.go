package workflow

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"

	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/governance"
	"github.com/gatework/fabric/plan"
	"github.com/gatework/fabric/rollout"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"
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

func readCheckpoint(ctx context.Context, st *store.Store, a *journal.Attempt, it *Item) (CheckpointReceipt, error) {
	var cp CheckpointReceipt
	if err := st.ReadJSON(ctx, CheckpointPath(a.ID, it.Mgmt), 0, &cp); err != nil {
		return cp, err
	}
	if cp.Switch != it.Member.Name || cp.Mgmt != it.Mgmt || cp.Before == nil || cp.Config == nil || cp.CheckpointFingerprint != cp.Config.Fingerprint || plan.Fingerprint(cp.Config) != it.Plan.Baseline() {
		return cp, ErrTampered
	}
	return cp, nil
}

// ReadReport also exposes receipts from an execution interrupted before the summary was written.
func ReadReport(ctx context.Context, root string, a *journal.Attempt, b *Bundle) (DeployReport, error) {
	var rep DeployReport
	st, err := store.OpenExisting(root)
	if err != nil {
		return rep, err
	}
	if a.Plan != b.ID {
		return rep, ErrTampered
	}
	err = st.ReadJSON(ctx, ReportPath(a.ID), 0, &rep)
	if err == nil {
		if rep.Attempt != a.ID || rep.Bundle != a.Plan {
			return rep, ErrTampered
		}
		return rep, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return rep, err
	}
	rep = DeployReport{Attempt: a.ID, Bundle: b.ID, Change: b.Change, Risk: b.Risk, Interrupted: true}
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
				r.Record = &rec
			} else if !errors.Is(err, journal.ErrNotFound) {
				return rep, err
			}
			rep.Results = append(rep.Results, r)
		}
	}
	return rep, nil
}

// Verification compares a fresh configuration and adjacency set with one execution.
type Verification struct {
	Switch string `json:"switch"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Verify uses read sessions only and never changes the original execution record.
func Verify(ctx context.Context, root string, b *Bundle, rep DeployReport, a *journal.Attempt, dial Dialer) ([]Verification, bool) {
	members := make(map[string]SwitchResult, len(rep.Results))
	for _, r := range rep.Results {
		members[r.Switch] = r
	}
	out := make([]Verification, 0, len(b.Items))
	ok := len(b.Items) > 0 && (rep.Decision.Allowed || rep.Interrupted) && len(rep.Denied) == 0 && a.Plan == b.ID && a.ID == rep.Attempt
	for _, it := range b.Items {
		r, found := members[it.Member.Name]
		v := Verification{Switch: it.Member.Name, Status: "unconfirmed"}
		if !found || r.Before == nil || r.Record == nil || a.Plan != b.ID || a.ID != rep.Attempt {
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

func verifySwitch(ctx context.Context, root string, b *Bundle, it *Item, r SwitchResult, a *journal.Attempt, dial Dialer) error {
	p := it.Plan
	rec, err := a.Record(ctx, p.Meta().ID, p.Target().ID)
	if err != nil {
		return err
	}
	digest, err := p.Digest()
	if err != nil {
		return err
	}
	if rec.Identity.PlanDigest != digest || rec.Identity.Device.Mgmt != p.Target().Mgmt || rec.Identity.Device.ID != p.Target().ID || rec.Identity.PlanID != p.Meta().ID || rec.Mode != apply.ModeExecute || rec.Unconfirmed || !rec.Sent() && rec.Status != apply.StatusSatisfied {
		return ErrTampered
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
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	cp, err := readCheckpoint(ctx, st, a, it)
	if err != nil {
		return err
	}
	if cfg == nil {
		return fmt.Errorf("missing running configuration")
	}
	if _, err := p.Verify(cp.Config, cfg); err != nil {
		return err
	}
	if rec.Observed.Valid() && cfg.Fingerprint != string(rec.Observed) {
		return fmt.Errorf("configuration changed since recorded readback")
	}
	after, err := health(ctx, sw, cfg, it, b)
	if err != nil {
		return err
	}
	if lost := rollout.Gate(*cp.Before, after); len(lost) > 0 {
		return fmt.Errorf("health loss: %v", lost)
	}
	if b.RestoreHealth != nil && len(rollout.Gate(*b.RestoreHealth, after)) > 0 {
		return fmt.Errorf("original checkpoint adjacencies have not recovered")
	}
	if b.Save && rec.Sent() && !r.Saved {
		return fmt.Errorf("running configuration verified; startup save unconfirmed")
	}
	return nil
}

// CheckRestore rebinds the reviewed rollback to the source checkpoint and its original topology.
func CheckRestore(ctx context.Context, root string, source *journal.Attempt, b *Bundle, it *Item, health *rollout.Health) error {
	restore, ok := it.Plan.Change().(nxos.CheckpointRestore)
	if !ok || source.ID != restore.Source || source.Plan != string(restore.Plan) || b.ID != source.Plan {
		return ErrTampered
	}
	original, ok := b.Item(it.Member.Name)
	if !ok || original.Mgmt != it.Mgmt || original.Member != it.Member || original.Hostname != it.Hostname {
		return ErrTampered
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return err
	}
	cp, err := readCheckpoint(ctx, st, source, original)
	if err != nil {
		return err
	}
	if cp.Checkpoint != restore.Name || cp.CheckpointFingerprint != string(restore.Fingerprint) || !reflect.DeepEqual(health, cp.Before) {
		return ErrTampered
	}
	return nil
}

// PlanRestore reviews one durable native checkpoint against the configuration currently on the switch.
func PlanRestore(ctx context.Context, root string, source *journal.Attempt, b *Bundle, addr netip.Addr, sw Switch, save bool, record governance.Record, now time.Time) (*Bundle, error) {
	if source.Plan != b.ID {
		return nil, ErrTampered
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	var it *Item
	for _, member := range b.Items {
		if member.Mgmt == addr.String() {
			it = member
			break
		}
	}
	if it == nil {
		return nil, ErrTampered
	}
	cp, err := readCheckpoint(ctx, st, source, it)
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
	if cfg == nil || !it.matchesHostname(cfg.Hostname) || !plan.Fingerprint(cfg).Valid() {
		return nil, ErrTampered
	}
	p, err := change.NewPlan(change.Meta{ID: "restore-" + it.Plan.Meta().ID, Created: now.UTC()}, it.Plan.Target(), cfg, change.Change[*device.Config](restore), plan.Fingerprint)
	if err != nil {
		return nil, err
	}
	item := &Item{Member: it.Member, Mgmt: it.Mgmt, Hostname: it.Hostname, Plan: p, Review: p.Commands()[0].Display(), Summary: map[string]int{"restore checkpoint": 1}}
	out := &Bundle{Snapshot: b.Snapshot, Intent: b.Intent, Baseline: b.Baseline, RestoreHealth: cp.Before, CreatedAt: now.UTC(), Save: save, Items: []*Item{item}, Change: record, Risk: b.Risk, Strategy: rollout.Strategy{WaveSize: 1}}
	out.Waves = rollout.Schedule([]rollout.Member{item.Member}, out.Strategy)
	out.ID, err = bundleID(out)
	return out, err
}
