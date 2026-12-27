package review

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/parallel"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

// errUnchanged marks a switch already in its desired state.
var errUnchanged = errors.New("workflow: switch unchanged")

// ErrNoIntent reports planning without an intent.
var ErrNoIntent = errors.New("workflow: planning needs an intent")

// PlanRequest selects what to plan.
type PlanRequest struct {
	Snapshot evidence.Digest
	Fleet    *inventory.Fleet
	// Baseline adds golden-configuration remediation; nil plans intent only.
	Baseline *baseline.Profile
	// Region and Switches narrow the plan; empty means everything.
	Region   string
	Switches []string
	Prune    bool
	// Extensions identifies the networks a wiring request may add.
	Extensions []provision.Placement
	// Reset, Networks and Removed carry a provisioning result's targeted deletions:
	// ports to return to factory state and retired networks or BGP
	// neighbors, per switch.
	Reset         map[string][]string
	Networks      map[fabric.VLAN]fabric.VNI
	Removed       map[string][]string
	Strategy      rollout.Strategy
	SaveProcedure evidence.Digest
	Now           time.Time
	// Before, when set, scopes the plan to the change from Before to the
	// fleet's intent: drift that both intents would correct is left out.
	Before *fabric.Intent
	// Change is the change record bound to the bundle.
	Change governance.Record
	// Risk tunes classification; the zero value uses the defaults.
	Risk governance.Policy
}

// Item is the plan for one switch.
type Item struct {
	Services      rollout.Transition           `json:"services"`
	SaveProcedure evidence.Digest              `json:"save_procedure,omitempty"`
	Member        rollout.Member               `json:"member"`
	Mgmt          string                       `json:"mgmt"`
	Plan          *change.Plan[*device.Config] `json:"-"`
	Ops           []plan.Op                    `json:"-"`
	// Review is the indented configuration an operator reads.
	Review string `json:"-"`
	// Summary counts operations by "action kind".
	Summary map[string]int `json:"summary"`
	Impact  plan.Impact    `json:"impact"`
	// EndpointIDs binds each distinct exposed MAC without publishing addresses.
	EndpointIDs []evidence.Digest `json:"endpoint_ids,omitempty"`
	// PeerMgmt reserves the other end even on a one-sided change.
	PeerMgmt string `json:"peer_mgmt,omitempty"`
	// AccessTargets are the live prerequisites of a saved server attachment.
	AccessTargets []plan.AccessTarget `json:"access_targets,omitempty"`
	// Hostname binds a declared alias observed at planning. Older plans use Member.Name.
	Hostname string        `json:"hostname,omitempty"`
	Peer     *PeerBaseline `json:"unchanged_peer,omitempty"`
}

// PeerBaseline binds the unchanged vPC peer required by a one-sided access repair.
type PeerBaseline struct {
	Device      ndevice.Device  `json:"device"`
	Hostname    string          `json:"hostname"`
	Fingerprint evidence.Digest `json:"fingerprint"`
	Domain      int             `json:"domain"`
}

// Refusal is a switch that could not be planned.
type Refusal struct {
	Code   string `json:"code"`
	Switch string `json:"switch"`
	Reason string `json:"reason"`
}

// BundleFormat binds inventory ownership and expected service transitions to review.
// Plans without a format predate these guarantees and must be regenerated.
const BundleFormat = 4

// Bundle is a reviewed, executable change across switches.
type Bundle struct {
	Environment    string          `json:"environment,omitempty"`
	Generation     evidence.Digest `json:"generation,omitempty"`
	ExecutionOwner string          `json:"execution_owner,omitempty"`
	Format         int             `json:"format"`
	Snapshot       evidence.Digest `json:"snapshot,omitempty"`
	Intent         evidence.Digest `json:"intent_digest,omitempty"`
	Baseline       evidence.Digest `json:"baseline_digest,omitempty"`
	Prune          bool            `json:"prune"`

	RestoreHealth *rollout.Health   `json:"restore_health,omitempty"`
	Save          bool              `json:"save"`
	ID            string            `json:"id"`
	CreatedAt     time.Time         `json:"created_at"`
	Items         []*Item           `json:"items"`
	Waves         []rollout.Wave    `json:"waves"`
	Strategy      rollout.Strategy  `json:"strategy"`
	Refused       []Refusal         `json:"refused"`
	Change        governance.Record `json:"change"`
	Risk          governance.Risk   `json:"risk"`
	// Unchanged counts switches already in the desired state.
	Unchanged  int                    `json:"unchanged"`
	Extensions []provision.Placement  `json:"extensions,omitempty"`
	Wiring     []provision.AccessLink `json:"wiring,omitempty"`
}

// Item returns the plan of a switch.
func (b *Bundle) Item(name string) (*Item, bool) {
	for _, it := range b.Items {
		if it.Member.Name == name {
			return it, true
		}
	}
	return nil, false
}

// IndexItems builds a read-only lookup for one execution after validation
// has established that each switch name occurs exactly once.
func (b *Bundle) IndexItems() map[string]*Item {
	items := make(map[string]*Item, len(b.Items))
	for _, it := range b.Items {
		items[it.Member.Name] = it
	}
	return items
}

// RefusalError reports every switch that prevented the whole batch from being accepted.
func (b *Bundle) RefusalError() error {
	var refusals []error
	for _, ref := range b.Refused {
		refusals = append(refusals, fmt.Errorf("workflow: %s: %s", ref.Switch, ref.Reason))
	}
	return errors.Join(refusals...)
}

// Plan compiles intent (and baseline) into verified per-switch plans and
// schedules them into waves. Switches whose evidence is incomplete, whose
// plan does not converge or whose result would be unsafe are refused.
func Plan(req PlanRequest) (*Bundle, error) {
	return PlanContext(context.Background(), req)
}

// PlanContext checks cancellation while verifying switches and assembling the schedule.
func PlanContext(ctx context.Context, req PlanRequest) (*Bundle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Fleet == nil || req.Fleet.Intent == nil {
		return nil, ErrNoIntent
	}
	if req.Now.IsZero() {
		req.Now = time.Now()
	}
	b := &Bundle{Format: BundleFormat, Environment: req.Fleet.SourceEnvironment, Generation: req.Fleet.Generation, Extensions: slices.Clone(req.Extensions), CreatedAt: req.Now.UTC(), Refused: []Refusal{}}
	intent, err := fabric.EncodeIntent(req.Fleet.Intent)
	if err != nil {
		return nil, err
	}
	b.Intent, b.Snapshot, b.Prune = evidence.DigestOf(intent), req.Snapshot, req.Prune
	if req.Baseline != nil {
		body, err := baseline.Encode(req.Baseline)
		if err != nil {
			return nil, err
		}
		b.Baseline = evidence.DigestOf(body)
	}
	chosen, missing, err := selectSwitches(req)
	if err != nil {
		return nil, err
	}
	// Switches plan independently; results keep fleet order.
	items, errs := parallel.Map(ctx, 0, chosen, func(ctx context.Context, sw *device.Switch) (*Item, error) {
		return planSwitch(ctx, req, sw)
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for i, sw := range chosen {
		it, err := items[i], errs[i]
		switch {
		case errors.Is(err, errUnchanged):
			b.Unchanged++
		case err != nil:
			b.Refused = append(b.Refused, Refusal{Switch: sw.Name, Code: refusalCode(err), Reason: err.Error()})
		default:
			b.Items = append(b.Items, it)
		}
	}
	for _, name := range missing {
		b.Refused = append(b.Refused, Refusal{Switch: name, Code: "evidence_incomplete", Reason: "expected member absent from observation"})
	}
	if err := checkAssignmentPeers(req.Fleet, b, chosen); err != nil {
		return nil, err
	}
	addresses := make([]string, 0, len(b.Items))
	for _, it := range b.Items {
		addresses = append(addresses, it.Mgmt)
		if it.PeerMgmt != "" {
			addresses = append(addresses, it.PeerMgmt)
		}
	}
	b.ExecutionOwner = req.Fleet.OwnerFor(addresses)
	if err := b.schedule(req); err != nil {
		return nil, err
	}
	id, err := BundleID(b)
	if err != nil {
		return nil, err
	}
	b.ID = id
	return b, nil
}

// schedule binds every member to its approved save before hashing the bundle.
func (b *Bundle) schedule(req PlanRequest) error {
	b.Change, b.Save = req.Change, req.SaveProcedure != ""
	if b.Save && !req.SaveProcedure.Valid() {
		return fmt.Errorf("%w: invalid save procedure", ErrTampered)
	}
	members := make([]rollout.Member, 0, len(b.Items))
	for _, it := range b.Items {
		it.SaveProcedure = req.SaveProcedure
		members = append(members, it.Member)
	}
	b.Risk = governance.Assess(riskItems(b.Items), riskPolicy(req.Risk))
	strategy := req.Strategy
	if b.Risk.Class == governance.ClassMajor {
		// Major changes go one switch at a time behind a canary.
		strategy.WaveSize, strategy.NoCanary = 1, false
	}
	b.Strategy = strategy
	b.Waves = rollout.Schedule(members, strategy)
	return rollout.Validate(b.Waves)
}

// The requested roster comes from intent. A truncated observation cannot
// silently shrink a regional or whole-fabric review to the responding subset.
func selectSwitches(req PlanRequest) ([]*device.Switch, []string, error) {
	var chosen []*device.Switch
	seen := map[string]bool{}
	for _, sw := range req.Fleet.Switches {
		if sw == nil || !selected(req, sw) {
			continue
		}
		if seen[sw.Name] {
			return nil, nil, fmt.Errorf("workflow: switch %q is ambiguous", sw.Name)
		}
		chosen = append(chosen, sw)
		seen[sw.Name] = true
	}
	var missing []string
	for _, name := range req.Switches {
		r, _, ok := req.Fleet.Intent.Locate(name)
		if !ok || req.Region != "" && r.Name != req.Region {
			return nil, nil, fmt.Errorf("workflow: switch %q is absent from selected intent", name)
		}
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	if len(req.Switches) == 0 {
		for _, r := range req.Fleet.Intent.Regions {
			if req.Region != "" && r.Name != req.Region {
				continue
			}
			for _, sw := range r.Switches {
				if !seen[sw.Name] {
					missing = append(missing, sw.Name)
				}
			}
		}
	}
	if len(chosen)+len(missing) == 0 {
		return nil, nil, fmt.Errorf("workflow: no declared targets in scope %q", req.Region)
	}
	slices.Sort(missing)
	return chosen, slices.Compact(missing), nil
}

func selected(req PlanRequest, sw *device.Switch) bool {
	if sw.Region == inventory.Unassigned {
		return false
	}
	if req.Region != "" && sw.Region != req.Region {
		return false
	}
	return len(req.Switches) == 0 || slices.Contains(req.Switches, sw.Name)
}

// planSwitch returns errUnchanged when the switch needs no change.
var (
	errCoverage  = errors.New("workflow: incomplete evidence")
	errIdentity  = errors.New("workflow: identity changed")
	errPlacement = errors.New("workflow: placement conflict")
	errBaseline  = errors.New("workflow: baseline conflict")
)

func refusalCode(err error) string {
	for _, c := range []struct {
		err  error
		code string
	}{
		{errCoverage, "evidence_incomplete"}, {errIdentity, "identity_changed"}, {errPlacement, "placement_conflict"}, {errBaseline, "baseline_conflict"},
		{plan.ErrStale, "plan_drifted"}, {plan.ErrUnsafe, "unsafe_plan"}, {plan.ErrCollateral, "collateral_change"}, {plan.ErrNotConverged, "not_converged"},
	} {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return "planning_failed"
}

func planSwitch(ctx context.Context, req PlanRequest, sw *device.Switch) (*Item, error) {
	if !sw.Configured() {
		return nil, fmt.Errorf("%w: configuration evidence is %s", errCoverage, sw.Coverage.Status(device.DimConfig))
	}
	r, s, ok := req.Fleet.Intent.Locate(sw.Name)
	if !ok {
		return nil, fmt.Errorf("switch is not in the intent")
	}
	if s.Mgmt.Addr != sw.Mgmt || !s.MatchesHostname(sw.Config.Hostname) {
		return nil, fmt.Errorf("%w: %s does not match the observed management address and hostname", errIdentity, s.Name)
	}
	d := plan.Compile(r, s)
	if req.Before == nil && len(req.Reset[s.Name])+len(req.Networks)+len(req.Removed[s.Name]) > 0 {
		return nil, fmt.Errorf("%w: targeted removal requires previous intent", plan.ErrUnsafe)
	}
	for _, name := range req.Reset[s.Name] {
		d.Reset = append(d.Reset, fabric.CanonicalPort(name))
	}
	maps.Copy(d.Remove.Networks, req.Networks)
	d.Remove.Neighbors = append(d.Remove.Neighbors, req.Removed[s.Name]...)
	if req.Baseline != nil {
		if err := req.Baseline.Resolve(r.Name, s.Role).ApplyTo(d, sw.Config); err != nil {
			return nil, fmt.Errorf("%w: %w", errBaseline, err)
		}
	}
	opt := plan.Options{Prune: req.Prune}
	ops, err := operations(req, sw, d, opt)
	if err != nil {
		return nil, err
	}
	if err := checkPlacement(req.Extensions, r, s, sw.Config, ops); err != nil {
		return nil, fmt.Errorf("%w: %w", errPlacement, err)
	}
	if len(ops) == 0 {
		return nil, errUnchanged
	}
	if err := plan.Safe(sw.Config, ops); err != nil {
		return nil, err
	}
	targets, err := plan.AccessTargets(r, s, sw.Config, ops)
	if err != nil {
		return nil, err
	}
	if len(targets) > 0 {
		ports := provision.ObserveAccessPorts(sw)
		for _, t := range targets {
			if err := ports.Check(t.Port, t.ExpectedMAC, t.ExpectedNeighbor); err != nil {
				return nil, err
			}
		}
	}
	if err := nxos.VerifyCommands(ctx, sw.Config, ops); err != nil {
		return nil, err
	}
	it, err := newItem(r, s, sw, ops, req.Now)
	if err != nil {
		return nil, err
	}
	it.EndpointIDs, err = AffectedEndpoints(sw, it.Impact)
	if err != nil {
		return nil, err
	}
	it.Impact.Endpoints = len(it.EndpointIDs)
	it.AccessTargets = targets
	if err := CheckAccessNumbers(sw, it); err != nil {
		return nil, err
	}
	if !strings.EqualFold(sw.Config.Hostname, s.Name) {
		it.Hostname = sw.Config.Hostname
	}
	return it, nil
}

// operations plans the full desired state, or only the change from
// req.Before when it is set.
func operations(req PlanRequest, sw *device.Switch, d *plan.Desired, opt plan.Options) ([]plan.Op, error) {
	if err := d.ValidateTarget(sw.Config); err != nil {
		return nil, err
	}
	if req.Before == nil {
		ops := plan.Diff(d, sw.Config, opt)
		if len(ops) == 0 {
			return nil, nil
		}
		return ops, plan.Converges(d, sw.Config, ops, opt)
	}
	before := plan.NewDesired()
	if r, s, ok := req.Before.Locate(sw.Name); ok {
		before = plan.Compile(r, s)
		if req.Baseline != nil {
			if err := req.Baseline.Resolve(r.Name, s.Role).ApplyTo(before, sw.Config); err != nil {
				return nil, err
			}
		}
	}
	return plan.Delta(before, d, sw.Config, opt)
}

func newItem(r *fabric.Region, s *fabric.Switch, sw *device.Switch, ops []plan.Op, at time.Time) (*Item, error) {
	cs, err := plan.NewChangeset(ops, nxos.Renderer{})
	if err != nil {
		return nil, err
	}
	meta := change.Meta{ID: "fabric-" + safe(sw.Name), Created: at.UTC()}
	target := ndevice.Device{ID: sw.Mgmt.String(), Name: sw.Name, Mgmt: sw.Mgmt, Platform: nxos.Platform}
	p, err := plan.NewPlan(meta, target, sw.Config, cs)
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	review, err := nxos.RenderConfig(cs.Ops())
	if err != nil {
		return nil, err
	}
	summary := map[string]int{}
	for _, op := range ops {
		summary[op.Action().String()+" "+string(op.Ref().Kind)]++
	}
	peer, _ := r.Peer(s.Name)
	var peerMgmt string
	if peer != "" {
		other, ok := r.Switch(peer)
		if !ok {
			return nil, fmt.Errorf("workflow: missing vPC peer %s", peer)
		}
		peerMgmt = other.Mgmt.Addr.Unmap().String()
	}
	targetConfig, err := plan.Simulate(sw.Config, cs.Ops())
	if err != nil {
		return nil, err
	}
	services, err := rollout.Between(sw.Config, targetConfig)
	if err != nil {
		return nil, err
	}
	return &Item{
		Services: services,
		PeerMgmt: peerMgmt,
		Member:   rollout.Member{Name: s.Name, Region: r.Name, Role: s.Role, VPCPeer: peer},
		Mgmt:     sw.Mgmt.String(),
		Plan:     p,
		Ops:      cs.Ops(),
		Review:   review,
		Summary:  summary,
		Impact:   plan.ImpactOf(cs.Ops(), sw.Config),
	}, nil
}

// BundleID is a digest of every envelope, so editing any plan changes it.
func BundleID(b *Bundle) (string, error) {
	var envs []change.Envelope
	for _, it := range b.Items {
		env, err := it.Plan.Envelope()
		if err != nil {
			return "", fmt.Errorf("workflow: %w", err)
		}
		envs = append(envs, env)
	}
	review := *b
	review.ID = ""
	body, err := json.Marshal(struct {
		Review Bundle            `json:"bundle"`
		Plans  []change.Envelope `json:"plans"`
	}{review, envs})
	if err != nil {
		return "", fmt.Errorf("workflow: %w", err)
	}
	return string(evidence.DigestOf(body)), nil
}

func riskPolicy(p governance.Policy) governance.Policy {
	if p == (governance.Policy{}) {
		return governance.DefaultPolicy()
	}
	return p
}

func riskItems(items []*Item) []governance.Item {
	out := make([]governance.Item, 0, len(items))
	for _, it := range items {
		out = append(out, governance.Item{Switch: it.Member.Name, Region: it.Member.Region, Role: it.Member.Role, Summary: it.Summary, Impact: it.Impact})
	}
	return out
}

// AffectedEndpoints identifies each locally learned MAC once across the union of
// disrupted VLANs and ports. Pure creations do not need a forwarding table.
func AffectedEndpoints(sw *device.Switch, impact plan.Impact) ([]evidence.Digest, error) {
	if len(impact.Disruptive) == 0 {
		return nil, nil
	}
	if !sw.Has(device.DimMACs) {
		return nil, fmt.Errorf("workflow: %s needs complete MAC evidence to assess the affected VLANs and ports", sw.Name)
	}
	vlans := map[fabric.VLAN]bool{}
	ports := map[string]bool{}
	for _, ref := range impact.Disruptive {
		kind, key, _ := strings.Cut(ref, ":")
		switch kind {
		case "vlan":
			v, err := fabric.ParseVLAN(key)
			if err != nil {
				return nil, err
			}
			vlans[v] = true
		case "port":
			ports[fabric.CanonicalPort(key)] = true
		default:
			return nil, fmt.Errorf("workflow: unrecognized endpoint impact %q", ref)
		}
	}
	seen := map[fabric.MAC]bool{}
	for _, e := range sw.State.MACs {
		if !e.PeerLearned && e.RemoteVTEP == "" && e.VLAN.Valid() && (vlans[e.VLAN] || ports[fabric.CanonicalPort(e.Port)]) {
			seen[e.MAC] = true
		}
	}
	var ids []evidence.Digest
	for mac := range seen {
		ids = append(ids, evidence.DigestString(string(mac)))
	}
	slices.Sort(ids)
	return ids, nil
}

// MatchesHostname accepts the reviewed identity and any approved rename.
func (it *Item) MatchesHostname(name string) bool {
	// A reviewed hostname operation may move a switch from its observed alias
	// to its canonical name. Both identify the same reviewed device.
	return name != "" && (strings.EqualFold(name, it.Member.Name) || strings.EqualFold(name, it.Hostname))
}
