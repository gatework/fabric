package deploy

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/ops"
	nrollout "github.com/gatework/netops/v2/rollout"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

// Switch is what deployment needs from one device. Every method opens and
// closes its own session.
type Switch interface {
	// Run executes read-only commands and returns outputs by command.
	Run(ctx context.Context, commands []string) (map[string]string, error)
	Read(ctx context.Context) (*device.Config, error)
	// CheckpointFor and Save must compare the running fingerprint on
	// their own session before issuing the respective device operation.
	CheckpointFor(ctx context.Context, name string, baseline evidence.Digest, commands []change.Command, procedure evidence.Digest) (*device.Config, error)
	Save(ctx context.Context, verified, procedure evidence.Digest) (ops.SaveReceipt, error)
	// Apply lends one session to netops apply and reports the operation
	// and close errors separately.
	Apply(ctx context.Context, run func(context.Context, apply.Session[*device.Config]) error) (opErr, closeErr error)
}

// A read-only comparison is optional. An unavailable comparison must never
// turn into a save command, even if the running state is already satisfied.
type startupVerifier interface {
	VerifyStartup(ctx context.Context, observed, procedure evidence.Digest) error
}

func startupMatches(ctx context.Context, sw Switch, observed, procedure evidence.Digest) bool {
	reader, ok := sw.(startupVerifier)
	return ok && observed.Valid() && procedure.Valid() && reader.VerifyStartup(ctx, observed, procedure) == nil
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
	Switch                string           `json:"switch"`
	Started               time.Time        `json:"started"`
	Ended                 time.Time        `json:"ended"`
	Before                *rollout.Health  `json:"health_before,omitempty"`
	After                 *rollout.Health  `json:"health_after,omitempty"`
	Mgmt                  string           `json:"mgmt"`
	Wave                  int              `json:"wave"`
	Outcome               Outcome          `json:"outcome"`
	Checkpoint            string           `json:"checkpoint,omitempty"`
	CheckpointFingerprint string           `json:"checkpoint_fingerprint,omitempty"`
	Lost                  []string         `json:"lost,omitempty"`
	SaveReceipt           *ops.SaveReceipt `json:"save_receipt,omitempty"`
	Saved                 bool             `json:"saved,omitempty"`
	Detail                string           `json:"detail,omitempty"`
	Record                *apply.Record    `json:"state,omitempty"`
	// observed is also available for a read-only satisfied attempt.
	observed evidence.Digest
}

// Report is the record of a deployment.
type Report struct {
	Interrupted bool                `json:"interrupted,omitempty"`
	Bundle      string              `json:"bundle"`
	Attempt     string              `json:"attempt"`
	Change      governance.Record   `json:"change"`
	Risk        governance.Risk     `json:"risk"`
	Decision    governance.Decision `json:"decision"`
	ApprovedBy  string              `json:"approved_by,omitempty"`
	Started     time.Time           `json:"started"`
	Ended       time.Time           `json:"ended"`
	Results     []SwitchResult      `json:"results"`
	// StoppedAt is the wave whose failure stopped the rollout, or zero.
	StoppedAt int `json:"stopped_at,omitempty"`
	// Denied lists plan and authorization refusals before execution.
	Denied []string `json:"denied,omitempty"`
	// ExecutionFailure identifies a failure of the rollout itself.
	ExecutionFailure failure.Code `json:"execution_failure,omitempty"`
}

// OK reports whether the gate passed and every switch was verified.
func (r Report) OK() bool {
	if r.Interrupted || r.ExecutionFailure != failure.CodeUnset || !r.Decision.Allowed || len(r.Denied) > 0 {
		return false
	}
	for _, s := range r.Results {
		if s.Outcome != OutcomeVerified {
			return false
		}
	}
	return r.StoppedAt == 0
}

// Request executes a bundle.
type Request struct {
	Attempt string
	// Checkpointed persists the baseline before any configuration command.
	Checkpointed func(context.Context, CheckpointReceipt) error
	Bundle       *review.Bundle
	Dial         Dialer
	Journal      Executions
	// Gate holds the operator's declarations for the change gate.
	Gate governance.GateOptions
	// Authorize, when set, must allow every switch of the bundle before
	// any device is contacted; one refusal refuses the bundle.
	Authorize func(ndevice.Device) error
	// Reauthorize runs for the whole wave before dialing and again before
	// each write after the durable intent. It must be safe for concurrent wave members.
	Reauthorize func(ndevice.Device) error
	// ApproveRestore confirms the full recovery bundle digest for the
	// authenticated holder, who must be independent of its requester.
	ApproveRestore func(evidence.Digest, ndevice.Device) error
	// AuthorizePeer checks permission to observe a vPC peer, including
	// a peer scheduled in a different wave. It must be concurrency-safe.
	AuthorizePeer func(ndevice.Device) error
	// Leases, when set, leases each wave's switches by management address
	// before the wave and releases them after it, so that no other gatework
	// tool changes them meanwhile. A conflict fails the wave.
	Leases   *lease.Manager
	Holder   lease.Holder
	LeaseTTL time.Duration // zero means one hour
	Now      func() time.Time
	Logger   *slog.Logger

	// Built on Deploy's private copy of the request before starting workers.
	itemsByName map[string]*review.Item
	// The scheduler adds results only between waves, after workers exit.
	verified map[string]SwitchResult
}

// Deploy executes the bundle wave by wave. Switches of a wave run
// concurrently; after a wave with any switch not verified, every later
// wave is skipped. Nothing is retried or rolled back automatically.
//
// The change gate runs first; a refused gate contacts no device.
func Deploy(ctx context.Context, req Request) (rep Report) {
	if req.Now == nil {
		req.Now = time.Now
	}
	if req.Bundle == nil {
		return Report{Attempt: req.Attempt, Denied: []string{"missing reviewed plan"}}
	}
	rep = Report{Attempt: req.Attempt, Bundle: req.Bundle.ID, Change: req.Bundle.Change, Risk: req.Bundle.Risk, Started: req.Now()}
	defer func() { rep.Ended = req.Now() }()
	gate := req.Gate
	gate.Now = req.Now()
	rep.Decision, _ = governance.Gate(req.Bundle.Change, req.Bundle.Risk, gate)
	if !rep.Decision.Allowed {
		return rep
	}
	if err := errors.Join(req.Bundle.RefusalError(), req.Bundle.Validate()); err != nil {
		rep.Denied = []string{err.Error()}
		return rep
	}
	if req.Bundle.ExecutionOwner != "cli" {
		rep.Denied = []string{"CLI execution ownership missing or conflicting"}
		return rep
	}
	if req.Logger == nil {
		req.Logger = slog.New(slog.DiscardHandler)
	}
	if rep.Denied = denials(req); len(rep.Denied) > 0 {
		return rep
	}
	if req.Bundle.RestoreHealth != nil {
		rep.ApprovedBy = req.Holder.Actor
	}
	req.itemsByName = req.Bundle.IndexItems()
	req.verified = make(map[string]SwitchResult)
	if req.Leases != nil {
		if req.LeaseTTL <= 0 {
			req.LeaseTTL = time.Hour
		}
		// A plan may be applied concurrently by the same actor. The lease
		// manager renews equal holders; give each execution its own identity.
		req.Holder.Purpose = cmp.Or(req.Attempt, req.Holder.Purpose, req.Bundle.ID) + "/" + rand.Text()
	}
	pending, _, err := ops.RunWaves(ctx, req.Bundle.Waves, nrollout.Strategy{}, func(ctx context.Context, w rollout.Wave) (int, error) {
		if err := req.checkWave(w); err != nil {
			rep.StoppedAt = w.Index
			for _, m := range w.Switches {
				rep.Results = append(rep.Results, SwitchResult{Switch: m.Name, Mgmt: req.itemsByName[m.Name].Mgmt,
					Wave: w.Index, Outcome: OutcomeSkipped, Detail: err.Error()})
			}
			return 0, err
		}
		results, leaseErr := runLeasedWave(ctx, req, w)
		rep.Results = append(rep.Results, results...)
		if leaseErr != nil {
			rep.StoppedAt = w.Index
			rep.ExecutionFailure = failure.Primary(leaseErr)
			return 0, fmt.Errorf("wave %d leases: %w", w.Index, leaseErr)
		}
		failed := 0
		for _, r := range results {
			if r.Outcome != OutcomeVerified {
				failed++
			} else {
				req.verified[r.Switch] = r
			}
		}
		if failed > 0 {
			rep.StoppedAt = w.Index
		}
		return failed, nil
	})
	// Cancellation can arrive after the final switch succeeded, even during
	// lease release. Preserve both facts if cleanup also failed.
	rep.Interrupted = err != nil && ctx.Err() != nil
	for _, w := range pending {
		for _, m := range w.Switches {
			it := req.itemsByName[m.Name]
			rep.Results = append(rep.Results, SwitchResult{Switch: m.Name, Mgmt: it.Mgmt, Wave: w.Index, Outcome: OutcomeSkipped})
		}
	}
	return rep
}

// Validate the whole wave before contacting any member. Each native step
// repeats the check through apply.Attempt after its intent is durable.
func (req Request) checkWave(w rollout.Wave) error {
	if err := req.checkWindow(); err != nil {
		return err
	}
	for _, member := range w.Switches {
		if err := req.checkPermissions(req.itemsByName[member.Name]); err != nil {
			return err
		}
	}
	return nil
}

// Both sides of a planned vPC change must still be executable, even when
// they are scheduled in separate waves. An unchanged peer only needs view.
func (req Request) checkPermissions(it *review.Item) error {
	if req.Reauthorize != nil && req.Reauthorize(ItemDevice(it)) != nil {
		return failure.New(failure.CodeRejected, "switch authorization")
	}
	var d ndevice.Device
	if peer := req.itemsByName[it.Member.VPCPeer]; peer != nil {
		d = ItemDevice(peer)
		if req.Reauthorize != nil && req.Reauthorize(d) != nil {
			return failure.New(failure.CodeRejected, "planned vPC peer authorization")
		}
	} else if it.Peer != nil {
		d = it.Peer.Device.Clone()
	} else {
		return nil
	}
	if req.AuthorizePeer != nil && req.AuthorizePeer(d) != nil {
		return failure.New(failure.CodeRejected, "vPC peer view permission")
	}
	return nil
}

func (req Request) checkWindow() error {
	gate := req.Gate
	gate.Now = req.Now()
	_, err := governance.Gate(req.Bundle.Change, req.Bundle.Risk, gate)
	return err
}

func runWave(ctx context.Context, req Request, w rollout.Wave) []SwitchResult {
	out := make([]SwitchResult, len(w.Switches))
	var wg sync.WaitGroup
	for i, m := range w.Switches {
		wg.Go(func() {
			it := req.itemsByName[m.Name]
			started := time.Now()
			defer func() {
				if recover() != nil {
					// Even the final journal or logger may fail after a write.
					out[i].Switch, out[i].Wave = m.Name, w.Index
					out[i].Outcome, out[i].Detail = OutcomeUncertain, string(failure.CodeInternal)
				}
			}()
			out[i] = deploySwitch(ctx, req, it)
			out[i].Wave = w.Index
			req.Logger.InfoContext(ctx, "deployment", "stage", "switch_finished", "attempt", req.Attempt, "wave", w.Index, "member", i+1, "plan_id", req.Bundle.ID, "environment", req.Bundle.Environment, "device_key", it.Plan.Target().ID, "duration_ms", time.Since(started).Milliseconds(), "outcome", out[i].Outcome)
		})
	}
	wg.Wait()
	return out
}

// health requires a complete answer for each protocol enabled on this switch.
func health(ctx context.Context, sw Switch, cfg *device.Config, it *review.Item, b *review.Bundle) (rollout.Health, error) {
	if cfg == nil || !it.MatchesHostname(cfg.Hostname) {
		return rollout.Health{}, errors.New("health: observed hostname differs from the reviewed switch")
	}
	// Standalone L2 access switches have carrier and local bundles to protect.
	// A recovery plan also compares the original checkpoint's link evidence.
	l2 := it.Member.Role == fabric.RoleOOB || (len(it.AccessTargets) > 0 || len(b.Wiring) > 0) && cfg.NVE == nil && cfg.BGP == nil && len(cfg.OSPF) == 0
	dims := rollout.HealthDimensions(cfg, l2 || b.RestoreHealth != nil && len(b.RestoreHealth.Links) != 0)
	s := device.Switch{Config: cfg}
	if err := observeProbes(ctx, sw, &s, nxos.EffectiveProbes(cfg, dims)[1:]); err != nil {
		return rollout.Health{}, err
	}
	if cfg.VPC != nil && (s.State.VPC == nil || s.State.VPC.DomainID != cfg.VPC.ID) {
		return rollout.Health{}, errPeerDrift
	}
	h := rollout.HealthOf(s.State)
	if cfg.VPC != nil {
		h.VPCPeerOK = s.State.VPC.ReadyForAccess(cfg.VPC.ID) && s.State.VPC.PeerLinkReady(cfg)
		if !h.ActiveVLANsKnown() {
			return rollout.Health{}, fmt.Errorf("%w: active vPC VLAN evidence missing", errPeerDrift)
		}
	}
	return h, nil
}

// CheckpointName names the checkpoint taken before a bundle is applied.
func CheckpointName(bundle string, at time.Time) string {
	return "fabric-" + bundle[:min(12, len(bundle))] + "-" + at.UTC().Format("20060102T150405")
}

func deploySwitch(ctx context.Context, req Request, it *review.Item) (res SwitchResult) {
	res = SwitchResult{Switch: it.Member.Name, Mgmt: it.Mgmt, Started: req.Now()}
	defer func() { res.Ended = req.Now() }()
	if err := ctx.Err(); err != nil {
		res.Outcome, res.Detail = OutcomeFailed, code(err)
		return res
	}
	if req.Journal == nil {
		res.Outcome, res.Detail = OutcomeFailed, string(failure.CodeStorage)
		return res
	}
	var plan apply.Plan[*device.Config] = it.Plan
	if restore, ok := it.Plan.Change().(nxos.CheckpointRestore); ok {
		plan = approvedRestore{Plan: it.Plan, name: restore.Name}
	}
	a, err := apply.Begin(ctx, apply.Request[*device.Config]{
		Plan: plan, Mode: apply.ModeExecute,
		Reauthorize: func(d ndevice.Device) error {
			if !samePlanTarget(it, d) {
				return review.ErrTampered
			}
			if err := req.checkWindow(); err != nil {
				return err
			}
			return req.checkPermissions(it)
		},
		Journal: req.Journal.Execution(it.Plan.Meta().ID, it.Plan.Target().ID), Now: req.Now,
	})
	if err != nil {
		res.Outcome, res.Detail = OutcomeFailed, code(err)
		return res
	}
	state := memberAttempt{attempt: a, stage: apply.StagePrecheck}
	err = state.run(ctx, req, it, &res)
	rec, finalErr := a.Finalize(ctx, state.stage, err, state.closeErr)
	res.Record = &rec
	res.SaveReceipt = rec.Clone().SaveReceipt
	// Save may succeed before a journal ACK fails. Only the durable final
	// record establishes that it completed, without retrying the device save.
	res.Saved = !rec.Unconfirmed && saved(rec)
	if finalErr != nil {
		if res.Outcome == "" || res.Outcome == OutcomeVerified {
			res.Outcome = OutcomeFailed
			if rec.Status == apply.StatusUncertain || rec.Unconfirmed {
				res.Outcome = OutcomeUncertain
			}
		}
		res.Detail = string(rec.Failure)
	}
	return res
}

type memberAttempt struct {
	attempt  *apply.Attempt[*device.Config]
	stage    apply.Stage
	closeErr error
}

// Stop at the worker boundary but still finalize the journal. Finalize
// distinguishes preflight failures from an outstanding or acknowledged write.
func (m *memberAttempt) run(ctx context.Context, req Request, it *review.Item, res *SwitchResult) (err error) {
	defer func() {
		if recover() != nil {
			res.Outcome = ""
			err = failure.New(failure.CodeInternal, "deploy")
		}
	}()
	return m.deploy(ctx, req, it, res)
}

func (m *memberAttempt) deploy(ctx context.Context, req Request, it *review.Item, res *SwitchResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkDeploymentPeer(ctx, req, it); err != nil {
		res.Outcome = preconditionOutcome(err)
		return err
	}
	addr, err := netip.ParseAddr(it.Mgmt)
	if err != nil {
		return err
	}
	sw := req.Dial(addr)
	cfg, err := sw.Read(ctx)
	if err != nil {
		return err
	}
	if cfg == nil || !it.MatchesHostname(cfg.Hostname) {
		res.Outcome = OutcomeDrifted
		return change.ErrDrifted
	}
	ready, err := it.Plan.Precheck(cfg)
	if err != nil {
		res.Outcome = preconditionOutcome(err)
		return err
	}
	m.stage = apply.StageHealth
	before, err := health(ctx, sw, cfg, it, req.Bundle)
	if err != nil {
		return err
	}
	res.Before = &before
	if before.HasVPC && !before.VPCPeerOK && req.Bundle.RestoreHealth == nil && !repairsVPC(it) {
		// The loss gate alone cannot detect a pair already down before a
		// one-sided change. Keep the recovery path available.
		res.Outcome = OutcomeDrifted
		return errPeerDrift
	}
	if ready == change.Satisfied {
		// Never repeat a previous save. A satisfied running configuration
		// alone says nothing about a requested startup configuration.
		m.stage = apply.StagePrecheck
		rec, err := m.attempt.Execute(ctx, observedConfig{cfg})
		if err != nil {
			return err
		}
		if rec.Status != apply.StatusSatisfied {
			return apply.ErrProtocol
		}
		res.observed = evidence.Digest(cfg.Fingerprint)
		if err := m.checkHealth(ctx, req, it, res, before); err != nil || !req.Bundle.Save {
			return err
		}
		m.stage = apply.StageSave
		if err := req.checkPermissions(it); err != nil {
			return err
		}
		matched := startupMatches(ctx, sw, res.observed, it.SaveProcedure)
		if err := m.attempt.ObserveStartup(ctx, res.observed, matched); err != nil {
			res.Outcome = OutcomeSaveFailed
			return err
		}
		return nil
	}
	if err := m.prepare(ctx, req, it, sw, res); err != nil {
		return err
	}
	return m.execute(ctx, req, it, sw, res)
}

type observedConfig struct{ cfg *device.Config }

func (s observedConfig) Read(context.Context) (*device.Config, error) { return s.cfg, nil }
func (observedConfig) Write(context.Context, change.Command) error    { return apply.ErrProtocol }

func (m *memberAttempt) execute(ctx context.Context, req Request, it *review.Item, sw Switch, res *SwitchResult) error {
	m.stage = apply.StageOpen
	opErr, closeErr := sw.Apply(ctx, func(ctx context.Context, s apply.Session[*device.Config]) error {
		if err := req.checkWindow(); err != nil {
			return err
		}
		_, err := m.attempt.Execute(ctx, s)
		return err
	})
	m.closeErr = closeErr
	if opErr != nil || closeErr != nil {
		if errors.Is(opErr, change.ErrDrifted) {
			res.Outcome = OutcomeDrifted
		}
		return opErr
	}
	rec := m.attempt.Record()
	if rec.Status == apply.StatusSatisfied {
		// The checkpoint matched the baseline. A later satisfied state
		// means another writer intervened before our first command.
		res.Outcome = OutcomeDrifted
		return change.ErrDrifted
	}
	if rec.Status != apply.StatusVerified || !rec.Observed.Valid() {
		return apply.ErrProtocol
	}
	res.observed = rec.Observed
	m.stage = apply.StageHealth
	cfg, err := sw.Read(ctx)
	if err != nil {
		return err
	}
	if cfg == nil || cfg.Fingerprint != string(rec.Observed) {
		return change.ErrDrifted
	}
	after, err := health(ctx, sw, cfg, it, req.Bundle)
	if err != nil {
		res.Outcome = OutcomeDegraded
		return err
	}
	if err := m.checkHealth(ctx, req, it, res, after); err != nil {
		return err
	}
	if req.Bundle.Save {
		m.stage = apply.StageSave
		if err := m.attempt.SaveWithReceipt(ctx, func(ctx context.Context) (ops.SaveReceipt, error) {
			return sw.Save(ctx, rec.Observed, it.SaveProcedure)
		}); err != nil {
			res.Outcome = OutcomeSaveFailed
			return err
		}
		res.Saved = true
	}
	return nil
}

func (m *memberAttempt) checkHealth(ctx context.Context, req Request, it *review.Item, res *SwitchResult, after rollout.Health) error {
	m.stage = apply.StageHealth
	res.After, res.Lost = &after, it.Services.Check(*res.Before, after)
	if req.Bundle.RestoreHealth != nil {
		res.Lost = append(res.Lost, rollout.Gate(*req.Bundle.RestoreHealth, after)...)
	}
	peer := req.itemsByName[it.Member.VPCPeer]
	if _, done := req.verified[it.Member.VPCPeer]; done && createsPeerLink(it) && createsPeerLink(peer) {
		if !after.VPCPeerOK {
			res.Lost = append(res.Lost, "vpc peer not established")
		} else if err := req.checkPermissions(it); err != nil {
			res.Outcome = OutcomeDegraded
			return err
		} else if err := checkPlannedPeer(ctx, req, peer, false); err != nil {
			res.Outcome = OutcomeDegraded
			return err
		}
	}
	if len(res.Lost) > 0 {
		res.Outcome = OutcomeDegraded
		return failure.New(failure.CodeUnconfirmed, "health")
	}
	res.Outcome = OutcomeVerified
	return nil
}

func (m *memberAttempt) prepare(ctx context.Context, req Request, it *review.Item, sw Switch, res *SwitchResult) error {
	if err := req.checkWindow(); err != nil {
		return err
	}
	name := CheckpointName(cmp.Or(req.Attempt, req.Bundle.ID), req.Now())
	var cfg *device.Config
	m.stage = apply.StageCheckpoint
	if err := m.attempt.Checkpoint(ctx, name, func(ctx context.Context) error {
		var err error
		cfg, err = sw.CheckpointFor(ctx, name, it.Plan.Baseline(), it.Plan.Commands(), it.SaveProcedure)
		if errors.Is(err, change.ErrDrifted) {
			res.Outcome = OutcomeDrifted
		}
		return err
	}); err != nil {
		return err
	}
	if cfg == nil || !it.MatchesHostname(cfg.Hostname) || !evidence.Digest(cfg.Fingerprint).Valid() || cfg.Fingerprint != string(it.Plan.Baseline()) {
		res.Outcome = OutcomeDrifted
		return change.ErrDrifted
	}
	res.Checkpoint, res.CheckpointFingerprint = name, cfg.Fingerprint
	if req.Checkpointed != nil {
		if err := req.Checkpointed(ctx, CheckpointReceipt{SwitchResult: *res, Config: cfg}); err != nil {
			res.Outcome = OutcomeFailed
			return failure.Wrap(failure.CodeStorage, "checkpoint record", err)
		}
	}
	m.stage = apply.StagePrecheck
	if err := deploymentPreconditions(ctx, req, it, sw, cfg); err != nil {
		res.Outcome = preconditionOutcome(err)
		return err
	}
	return nil
}

func deploymentPreconditions(ctx context.Context, req Request, it *review.Item, sw Switch, cfg *device.Config) error {
	if it.Peer == nil && req.itemsByName[it.Member.VPCPeer] == nil && review.AccessVPC(cfg, it) {
		return errors.New("workflow: replan the vPC repair with both peers to identify the unchanged peer")
	}
	return verifyAccessPorts(ctx, sw, cfg, it)
}

func preconditionOutcome(err error) Outcome {
	if errors.Is(err, change.ErrDrifted) || errors.Is(err, errImpactIncreased) || errors.Is(err, errPeerDrift) {
		return OutcomeDrifted
	}
	return OutcomeFailed
}

// approvedRestore sends the frozen checkpoint name through the driver's
// native rollback dialogue. The reviewed digest remains the bundle's plan.
type approvedRestore struct {
	apply.Plan[*device.Config]
	name string
}

func (approvedRestore) Commands() []change.Command  { return nil }
func (r approvedRestore) RestoreCheckpoint() string { return r.name }

// code is the stable failure code of err for reports.
func code(err error) string { return string(failure.Primary(err)) }

// ItemDevice describes a bundle item as a device, for authorization and
// leases: ID and name are the switch name, the site is its region.
func ItemDevice(it *review.Item) ndevice.Device {
	addr, _ := netip.ParseAddr(it.Mgmt)
	return ndevice.Device{
		ID: it.Member.Name, Name: it.Member.Name, Mgmt: addr, Platform: nxos.Platform,
		Role: it.Member.Role.String(), Site: it.Member.Region,
	}
}

// denials returns the authorization refusals of the bundle's switches.
func denials(req Request) []string {
	peerAuth := req.AuthorizePeer
	if peerAuth == nil {
		peerAuth = req.Authorize
	}
	var out []string
	for _, it := range req.Bundle.Items {
		if req.Bundle.RestoreHealth != nil {
			requester, reviewer := it.Plan.Meta().Author, req.Holder.Actor
			if req.Attempt == "" || req.Leases == nil || req.Authorize == nil || req.ApproveRestore == nil ||
				requester == "" || requester != req.Bundle.Change.Requester || requester != strings.TrimSpace(requester) ||
				reviewer == "" || reviewer != strings.TrimSpace(reviewer) || reviewer == requester ||
				req.ApproveRestore(evidence.Digest(req.Bundle.ID), ItemDevice(it)) != nil {
				out = append(out, it.Member.Name)
				continue
			}
		}
		if req.Authorize != nil {
			if err := req.Authorize(ItemDevice(it)); err != nil {
				out = append(out, it.Member.Name)
			}
		}
		if peerAuth != nil && it.Peer != nil {
			if err := peerAuth(it.Peer.Device); err != nil {
				out = append(out, it.Peer.Device.ID)
			}
		}
	}
	return out
}
