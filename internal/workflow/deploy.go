package workflow

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gatework/netops/change"

	"github.com/gatework/netops/apply"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lease"
	"github.com/gatework/netops/ops"
	nrollout "github.com/gatework/netops/rollout"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/governance"
	"github.com/gatework/fabric/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

// Switch is what deployment needs from one device. Every method opens and
// closes its own session.
type Switch interface {
	// Run executes read-only commands and returns outputs by command.
	Run(ctx context.Context, commands []string) (map[string]string, error)
	Read(ctx context.Context) (*device.Config, error)
	// Checkpoint reads the running configuration, then records it under
	// name, in one session, and returns what it read.
	Checkpoint(ctx context.Context, name string) (*device.Config, error)
	// Save copies the running configuration to startup.
	Save(ctx context.Context) error
	// Apply lends one session to netops apply and reports the operation
	// and close errors separately.
	Apply(ctx context.Context, run func(context.Context, apply.Session[*device.Config]) error) (opErr, closeErr error)
}

// Executions persists the execution record of a plan on a switch. The
// netops store/journal.Journal implements it.
type Executions interface {
	Execution(planID, deviceID string) apply.Journal
}

// Dialer returns the device behind a management address.
type Dialer func(mgmt netip.Addr) Switch

// Outcome is how one switch's deployment ended.
type Outcome string

// Outcomes. Only OutcomeVerified lets the rollout continue.
const (
	OutcomeVerified   Outcome = "verified"
	OutcomeSkipped    Outcome = "skipped"
	OutcomeDrifted    Outcome = "drifted"
	OutcomeFailed     Outcome = "failed"
	OutcomeUncertain  Outcome = "uncertain"
	OutcomeDegraded   Outcome = "degraded"
	OutcomeSaveFailed Outcome = "save_failed"
)

// SwitchResult is one switch's deployment record.
type SwitchResult struct {
	Switch                string          `json:"switch"`
	Started               time.Time       `json:"started"`
	Ended                 time.Time       `json:"ended"`
	Before                *rollout.Health `json:"health_before,omitempty"`
	After                 *rollout.Health `json:"health_after,omitempty"`
	Mgmt                  string          `json:"mgmt"`
	Wave                  int             `json:"wave"`
	Outcome               Outcome         `json:"outcome"`
	Checkpoint            string          `json:"checkpoint,omitempty"`
	CheckpointFingerprint string          `json:"checkpoint_fingerprint,omitempty"`
	Lost                  []string        `json:"lost,omitempty"`
	Saved                 bool            `json:"saved,omitempty"`
	Detail                string          `json:"detail,omitempty"`
	Record                *apply.Record   `json:"state,omitempty"`
}

// DeployReport is the record of a deployment.
type DeployReport struct {
	Interrupted bool                `json:"interrupted,omitempty"`
	Bundle      string              `json:"bundle"`
	Attempt     string              `json:"attempt"`
	Change      governance.Record   `json:"change"`
	Risk        governance.Risk     `json:"risk"`
	Decision    governance.Decision `json:"decision"`
	Started     time.Time           `json:"started"`
	Ended       time.Time           `json:"ended"`
	Results     []SwitchResult      `json:"results"`
	// StoppedAt is the wave whose failure stopped the rollout, or zero.
	StoppedAt int `json:"stopped_at,omitempty"`
	// Denied lists the authorization refusals that stopped the bundle.
	Denied []string `json:"denied,omitempty"`
}

// OK reports whether the gate passed and every switch was verified.
func (r DeployReport) OK() bool {
	if r.Interrupted || !r.Decision.Allowed || len(r.Denied) > 0 {
		return false
	}
	for _, s := range r.Results {
		if s.Outcome != OutcomeVerified {
			return false
		}
	}
	return r.StoppedAt == 0
}

// DeployRequest executes a bundle.
type DeployRequest struct {
	Attempt string
	// Checkpointed persists the baseline before any configuration command.
	Checkpointed func(context.Context, CheckpointReceipt) error
	Bundle       *Bundle
	Dial         Dialer
	Journal      Executions
	// Gate holds the operator's declarations for the change gate.
	Gate governance.GateOptions
	// Authorize, when set, must allow every switch of the bundle before
	// any device is contacted; one refusal refuses the bundle.
	Authorize func(ndevice.Device) error
	// AuthorizePeer checks permission to observe an unchanged vPC peer.
	AuthorizePeer func(ndevice.Device) error
	// Leases, when set, leases each wave's switches by management address
	// before the wave and releases them after it, so that no other gatework
	// tool changes them meanwhile. A conflict fails the wave.
	Leases   *lease.Manager
	Holder   lease.Holder
	LeaseTTL time.Duration // zero means one hour
	Now      func() time.Time
	Logger   *slog.Logger
}

// Deploy executes the bundle wave by wave. Switches of a wave run
// concurrently; after a wave with any switch not verified, every later
// wave is skipped. Nothing is retried or rolled back automatically.
//
// The change gate runs first; a refused gate contacts no device.
func Deploy(ctx context.Context, req DeployRequest) (rep DeployReport) {
	if req.Now == nil {
		req.Now = time.Now
	}
	rep = DeployReport{Attempt: req.Attempt, Bundle: req.Bundle.ID, Change: req.Bundle.Change, Risk: req.Bundle.Risk, Started: req.Now()}
	defer func() { rep.Ended = req.Now() }()
	gate := req.Gate
	gate.Now = req.Now()
	rep.Decision, _ = governance.Gate(req.Bundle.Change, req.Bundle.Risk, gate)
	if !rep.Decision.Allowed {
		return rep
	}
	if err := errors.Join(req.Bundle.refused(), req.Bundle.validate()); err != nil {
		rep.Denied = []string{err.Error()}
		return rep
	}
	if req.Logger == nil {
		req.Logger = slog.New(slog.DiscardHandler)
	}
	if rep.Denied = denials(req); len(rep.Denied) > 0 {
		return rep
	}
	if req.Leases != nil {
		if req.LeaseTTL <= 0 {
			req.LeaseTTL = time.Hour
		}
		// A plan may be applied concurrently by the same actor. The lease
		// manager renews equal holders; give each execution its own identity.
		if req.Attempt != "" {
			req.Holder.Purpose = req.Attempt
		} else {
			req.Holder.Purpose = cmp.Or(req.Holder.Purpose, req.Bundle.ID) + "/" + rand.Text()
		}
	}
	pending, _, err := ops.RunWaves(ctx, req.Bundle.Waves, nrollout.Strategy{}, func(ctx context.Context, w rollout.Wave) (int, error) {
		results, leaseErr := runLeasedWave(ctx, req, w)
		rep.Results = append(rep.Results, results...)
		if leaseErr != nil {
			rep.StoppedAt = w.Index
			return 0, fmt.Errorf("wave %d leases: %w", w.Index, leaseErr)
		}
		failed := 0
		for _, r := range results {
			if r.Outcome != OutcomeVerified {
				failed++
			}
		}
		if failed > 0 {
			rep.StoppedAt = w.Index
		}
		return failed, nil
	})
	if err != nil {
		rep.Denied = append(rep.Denied, err.Error())
	}
	for _, w := range pending {
		for _, m := range w.Switches {
			it, _ := req.Bundle.Item(m.Name)
			rep.Results = append(rep.Results, SwitchResult{Switch: m.Name, Mgmt: it.Mgmt, Wave: w.Index, Outcome: OutcomeSkipped})
		}
	}
	return rep
}

func runWave(ctx context.Context, req DeployRequest, w rollout.Wave) []SwitchResult {
	out := make([]SwitchResult, len(w.Switches))
	var wg sync.WaitGroup
	for i, m := range w.Switches {
		wg.Go(func() {
			it, _ := req.Bundle.Item(m.Name)
			out[i] = deploySwitch(ctx, req, it)
			out[i].Wave = w.Index
			req.Logger.InfoContext(ctx, "switch deployed", "switch", m.Name, "wave", w.Index, "outcome", out[i].Outcome)
		})
	}
	wg.Wait()
	return out
}

var adjacencyDimensions = []evidence.Dimension{device.DimNVEPeers, device.DimBGP, device.DimOSPF, device.DimVPC}

// health requires a complete answer for each protocol enabled on this switch.
func health(ctx context.Context, sw Switch, cfg *device.Config, it *Item, b *Bundle) (rollout.Health, error) {
	if cfg == nil {
		var err error
		cfg, err = sw.Read(ctx)
		if err != nil {
			return rollout.Health{}, err
		}
		if cfg == nil {
			return rollout.Health{}, errors.New("health: no configuration")
		}
	}
	if !it.matchesHostname(cfg.Hostname) {
		return rollout.Health{}, errors.New("health: observed hostname differs from the reviewed switch")
	}
	dims := adjacencyDimensions
	// Standalone L2 access switches have carrier and local bundles to protect.
	// A recovery plan also compares the original checkpoint's link evidence.
	l2 := it.Member.Role == fabric.RoleOOB || (len(it.AccessTargets) > 0 || len(b.Wiring) > 0) && cfg.NVE == nil && cfg.BGP == nil && len(cfg.OSPF) == 0
	if l2 || b.RestoreHealth != nil && (len(b.RestoreHealth.Links) != 0 || len(b.RestoreHealth.Bundled) != 0) {
		dims = append(slices.Clone(dims), device.DimInterfaces)
		for _, intf := range cfg.Interfaces {
			if intf.Kind == device.KindPortChannel {
				dims = append(dims, device.DimPortChannels)
				break
			}
		}
	}
	s := device.Switch{Config: cfg}
	if err := observeProbes(ctx, sw, &s, nxos.EffectiveProbes(cfg, dims)[1:]); err != nil {
		return rollout.Health{}, err
	}
	return rollout.HealthOf(s.State), nil
}

func (it *Item) matchesHostname(name string) bool {
	// A reviewed hostname operation may move a switch from its observed alias
	// to its canonical name. Both identify the same reviewed device.
	return name != "" && (strings.EqualFold(name, it.Member.Name) || strings.EqualFold(name, it.Hostname))
}

// CheckpointName names the checkpoint taken before a bundle is applied.
func CheckpointName(bundle string, at time.Time) string {
	return "fabric-" + bundle[:min(12, len(bundle))] + "-" + at.UTC().Format("20060102T150405")
}

func deploySwitch(ctx context.Context, req DeployRequest, it *Item) (res SwitchResult) {
	res = SwitchResult{Switch: it.Member.Name, Mgmt: it.Mgmt, Started: req.Now()}
	defer func() { res.Ended = req.Now() }()
	if err := ctx.Err(); err != nil {
		res.Outcome, res.Detail = OutcomeFailed, code(err)
		return res
	}
	if err := checkUnchangedPeer(ctx, req, it); err != nil {
		res.Outcome, res.Detail = preconditionOutcome(err), err.Error()
		return res
	}
	return deployMember(ctx, req, it, res)
}

func deployMember(ctx context.Context, req DeployRequest, it *Item, res SwitchResult) SwitchResult {
	addr, err := netip.ParseAddr(it.Mgmt)
	if err != nil {
		res.Outcome, res.Detail = OutcomeFailed, "invalid management address"
		return res
	}
	sw := req.Dial(addr)
	before, err := health(ctx, sw, nil, it, req.Bundle)
	if err != nil {
		res.Outcome, res.Detail = OutcomeFailed, "pre-change health: "+code(err)
		return res
	}
	res.Before = &before
	name := CheckpointName(cmp.Or(req.Attempt, req.Bundle.ID), req.Now())
	cfg, err := sw.Checkpoint(ctx, name)
	if err != nil {
		res.Outcome, res.Detail = OutcomeFailed, "checkpoint: "+code(err)
		return res
	}
	if cfg == nil || !it.matchesHostname(cfg.Hostname) || !evidence.Digest(cfg.Fingerprint).Valid() || cfg.Fingerprint != string(it.Plan.Baseline()) {
		res.Outcome, res.Detail = OutcomeDrifted, "configuration differs from the reviewed baseline"
		return res
	}
	res.Checkpoint, res.CheckpointFingerprint = name, cfg.Fingerprint
	if req.Checkpointed != nil {
		if err := req.Checkpointed(ctx, CheckpointReceipt{SwitchResult: res, Config: cfg}); err != nil {
			res.Outcome, res.Detail = OutcomeFailed, "checkpoint record: "+code(err)
			return res
		}
	}
	if err := deploymentPreconditions(ctx, req, it, sw, cfg); err != nil {
		res.Outcome, res.Detail = preconditionOutcome(err), err.Error()
		return res
	}
	rec, outcome := execute(ctx, req, it, sw)
	res.Record, res.Outcome = &rec, outcome
	if outcome != OutcomeVerified {
		res.Detail = string(rec.Failure)
		return res
	}
	after, err := health(ctx, sw, nil, it, req.Bundle)
	if err != nil {
		res.Outcome, res.Detail = OutcomeDegraded, "post-change health: "+code(err)
		return res
	}
	res.After, res.Lost = &after, rollout.Gate(before, after)
	if req.Bundle.RestoreHealth != nil {
		res.Lost = append(res.Lost, rollout.Gate(*req.Bundle.RestoreHealth, after)...)
	}
	if len(res.Lost) > 0 {
		res.Outcome = OutcomeDegraded
		return res
	}
	if req.Bundle.Save && rec.Status == apply.StatusVerified {
		if err := sw.Save(ctx); err != nil {
			res.Outcome, res.Detail = OutcomeSaveFailed, "save: "+code(err)
			return res
		}
		res.Saved = true
	}
	return res
}

func deploymentPreconditions(ctx context.Context, req DeployRequest, it *Item, sw Switch, cfg *device.Config) error {
	if it.Peer == nil {
		_, peerPlanned := req.Bundle.Item(it.Member.VPCPeer)
		if !peerPlanned && accessVPC(cfg, it) {
			return errors.New("workflow: replan the vPC repair with both peers to identify the unchanged peer")
		}
	}
	return verifyAccessPorts(ctx, sw, cfg, it)
}

func preconditionOutcome(err error) Outcome {
	if errors.Is(err, errImpactIncreased) || errors.Is(err, errPeerDrift) {
		return OutcomeDrifted
	}
	return OutcomeFailed
}

// execute runs the plan through netops apply in one session: precheck,
// journaled writes and readback verification. A failed logout after a
// verified change is recorded before the result is returned.
func execute(ctx context.Context, req DeployRequest, it *Item, sw Switch) (apply.Record, Outcome) {
	var rec apply.Record
	j := req.Journal.Execution(it.Plan.Meta().ID, it.Plan.Target().ID)
	opErr, closeErr := sw.Apply(ctx, func(ctx context.Context, s apply.Session[*device.Config]) error {
		if restore, ok := it.Plan.Change().(nxos.CheckpointRestore); ok {
			native, ok := s.(interface {
				Rollback(ctx context.Context, name string) error
			})
			if !ok {
				return failure.New(failure.CodeUnsupported, "native checkpoint rollback")
			}
			s = restoreSession{Session: s, restore: restore, rollback: native.Rollback}
		}
		var err error
		rec, err = apply.Run(ctx, apply.Request[*device.Config]{
			Plan:    it.Plan,
			Session: s,
			Journal: j, Mode: apply.ModeExecute,
			Now: req.Now,
		})
		return err
	})
	if rec.Status == "" {
		// The session never opened: nothing was journaled or sent.
		digest, _ := it.Plan.Digest()
		rec = apply.Record{Schema: apply.SchemaVersion, Identity: apply.Identity{Device: it.Plan.Target(), PlanID: it.Plan.Meta().ID, PlanDigest: digest, Baseline: it.Plan.Baseline()},
			Mode: apply.ModeExecute, Status: apply.StatusFailed, Failure: failure.Primary(opErr), Started: req.Now(), Finished: req.Now(), Unconfirmed: true}
	}
	rec, finalErr := apply.Finalize(ctx, j, rec, closeErr)
	switch {
	case rec.Unconfirmed || finalErr != nil && rec.Sent():
		return rec, OutcomeUncertain
	case opErr != nil || finalErr != nil:
		if rec.Status == apply.StatusUncertain {
			return rec, OutcomeUncertain
		}
		return rec, OutcomeFailed
	case rec.Status.Success():
		return rec, OutcomeVerified
	case rec.Status == apply.StatusUncertain:
		return rec, OutcomeUncertain
	default:
		return rec, OutcomeFailed
	}
}

// restoreSession submits the reviewed operation through the driver's atomic rollback dialogue.
type restoreSession struct {
	apply.Session[*device.Config]
	restore  nxos.CheckpointRestore
	rollback func(context.Context, string) error
}

func (s restoreSession) Write(ctx context.Context, cmd change.Command) error {
	script, err := s.restore.Render(nil)
	if err != nil || cmd != script.Commands[0] {
		return ErrTampered
	}
	return s.rollback(ctx, s.restore.Name)
}

// code is the stable failure code of err for reports.
func code(err error) string { return string(failure.Primary(err)) }

// ItemDevice describes a bundle item as a device, for authorization and
// leases: ID and name are the switch name, the site is its region.
func ItemDevice(it *Item) ndevice.Device {
	addr, _ := netip.ParseAddr(it.Mgmt)
	return ndevice.Device{
		ID: it.Member.Name, Name: it.Member.Name, Mgmt: addr, Platform: nxos.Platform,
		Role: it.Member.Role.String(), Site: it.Member.Region,
	}
}

// denials returns the authorization refusals of the bundle's switches.
func denials(req DeployRequest) []string {
	peerAuth := req.AuthorizePeer
	if peerAuth == nil {
		peerAuth = req.Authorize
	}
	var out []string
	for _, it := range req.Bundle.Items {
		if req.Authorize != nil {
			if err := req.Authorize(ItemDevice(it)); err != nil {
				out = append(out, err.Error())
			}
		}
		if peerAuth != nil && it.Peer != nil {
			if err := peerAuth(it.Peer.Device); err != nil {
				out = append(out, err.Error())
			}
		}
	}
	return out
}
