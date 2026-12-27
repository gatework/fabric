package review

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/gatework/netops/v2/change"
	netdevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

// Format identifies the canonical review document. Changing the scope
// contract requires a fresh plan and approval, even for identical scripts.
const Format = 3

// Segment is the reviewed target bridge domain and its routing context.
// VLAN is local to the target and may differ from the source VLAN.
type Segment struct {
	Region string
	VNI    fabric.VNI
	VLAN   fabric.VLAN
	VRF    string
}

// Plan is an immutable, reviewed leaf repair. It has no execution capability.
type Plan struct {
	bound  *change.Plan[*device.Config]
	source source
	kind   Kind
	vlan   fabric.VLAN
}

// Matches reports whether the change request describes exactly this repair.
func (p *Plan) Matches(sourceID string, kind Kind, vni fabric.VNI, vlan fabric.VLAN) bool {
	return p != nil && p.bound != nil && p.source.ID == sourceID && p.source.VNI == vni && p.kind == kind && p.vlan == vlan
}

// Target returns the inventory identity bound to the plan.
func (p *Plan) Target() netdevice.Device { return p.bound.Target() }

// Segment returns a copy of the scope to bind to external evidence.
func (p *Plan) Segment() Segment {
	return Segment{Region: p.source.Region, VNI: p.source.VNI, VLAN: p.vlan, VRF: p.source.VRF}
}

// Baseline identifies the observed target configuration.
func (p *Plan) Baseline() evidence.Digest { return p.bound.Baseline() }

// Script returns a private copy of both reviewed scripts.
func (p *Plan) Script() change.Script { return p.bound.Script() }

type document struct {
	VLAN   fabric.VLAN     `json:"vlan"`
	Format int             `json:"format"`
	Kind   Kind            `json:"kind"`
	Source source          `json:"source"`
	Plan   json.RawMessage `json:"plan"`
}

// Encode returns the document whose exact bytes the approval system must bind.
func (p *Plan) Encode() ([]byte, error) {
	if p == nil || p.bound == nil {
		return nil, change.ErrInvalid
	}
	e, err := p.bound.Envelope()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return json.Marshal(document{Format: Format, Kind: p.kind, Source: p.source, VLAN: p.vlan, Plan: raw})
}

// Decode rejects legacy bare envelopes and unapproved or inverted plans.
func Decode(body []byte, approved evidence.Digest) (*Plan, error) {
	var doc document
	if evidence.DigestOf(body) != approved || json.Unmarshal(body, &doc) != nil || doc.Format != Format || !doc.VLAN.Valid() || !doc.Source.valid() || (doc.Kind != AddGateway && doc.Kind != MapVLAN) {
		return nil, change.ErrInvalid
	}
	codec, err := plan.Codec(nxos.Renderer{})
	if err != nil {
		return nil, err
	}
	bound, err := codec.Decode(doc.Plan)
	if err != nil {
		return nil, err
	}
	if bound.Inverted() || !doc.Source.allows(bound.Target()) || bound.Meta().ID != bound.Target().ID {
		return nil, change.ErrInvalid
	}
	p := &Plan{bound: bound, source: doc.Source, kind: doc.Kind, vlan: doc.VLAN}
	canonical, err := p.Encode()
	if err != nil || !bytes.Equal(canonical, body) || !p.validScope() {
		return nil, change.ErrInvalid
	}
	return p, nil
}

// Precheck reconstructs the only permitted operation from the reviewed source
// and the fresh target configuration, then replays its rendered commands.
func Precheck(ctx context.Context, p *Plan, before *device.Config) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.bound == nil || before == nil || plan.Fingerprint(before) != p.Baseline() {
		return change.ErrDrifted
	}
	if !before.MatchesIdentity(p.Target().Name, p.Target().Mgmt) {
		return change.ErrDrifted
	}
	if ready, err := p.bound.Precheck(before); err != nil || ready != change.Ready {
		return change.ErrDrifted
	}
	expected := targetChange(before, p.kind, p.source)
	cs, ok := plan.ChangesetOf(p.bound)
	if !ok || expected.group != Ready || expected.vlan != p.vlan || !reflect.DeepEqual(cs.Ops(), expected.ops) {
		return change.ErrInvalid
	}
	rendered, err := cs.Render(before)
	if err != nil {
		return err
	}
	script := p.Script()
	if !slices.Equal(script.Commands, rendered.Commands) || !slices.Equal(script.Rollback, rendered.Rollback) {
		return change.ErrInvalid
	}
	if err := nxos.VerifyCommands(ctx, before, expected.ops); err != nil {
		return err
	}
	simulated, err := plan.Simulate(before, expected.ops)
	if err != nil {
		return err
	}
	if targetChange(simulated, p.kind, p.source).group != Unchanged {
		return change.ErrUnverified
	}
	return plan.Untouched(before, simulated, expected.ops)
}

// Verify checks the entire readback against the prechecked simulation.
func Verify(ctx context.Context, p *Plan, before, after *device.Config) error {
	if err := Precheck(ctx, p, before); err != nil {
		return err
	}
	if after == nil || !after.MatchesIdentity(p.Target().Name, p.Target().Mgmt) {
		return change.ErrUnverified
	}
	if _, err := p.bound.Verify(before, after); err != nil {
		return err
	}
	cs, _ := plan.ChangesetOf(p.bound)
	expected, err := plan.Simulate(before, cs.Ops())
	if err != nil {
		return err
	}
	return plan.Untouched(expected, after, nil)
}

// validScope validates the portable operation independently of live evidence.
// Precheck additionally reconstructs the repair from the target configuration.
func (p *Plan) validScope() bool {
	cs, ok := plan.ChangesetOf(p.bound)
	if !ok {
		return false
	}
	ops := cs.Ops()
	if len(ops) != 1 {
		return false
	}
	switch o := ops[0].(type) {
	case plan.SVIOp:
		if p.kind != AddGateway || o.VLAN != p.vlan || o.Have == nil || o.Want == nil || o.Have.Address.IsValid() ||
			!o.Have.Anycast || o.Have.IPForward || o.Have.VRF != p.source.VRF {
			return false
		}
		want := *o.Have
		want.Address = p.source.Address
		if *o.Want != want {
			return false
		}
	case plan.VLANOp:
		if p.kind != MapVLAN || o.VLAN != p.vlan || o.Have == nil || o.Want == nil || o.Have.VNI != 0 || o.Have.Unavailable() {
			return false
		}
		want := *o.Have
		want.VNI = p.source.VNI
		if *o.Want != want {
			return false
		}
	default:
		return false
	}
	rendered, err := cs.Render(nil)
	script := p.Script()
	return err == nil && slices.Equal(script.Commands, rendered.Commands) && slices.Equal(script.Rollback, rendered.Rollback)
}

// CheckSource re-derives the approved gateway from a fresh standard leaf.
// The caller verifies inventory membership, freshness and access separately.
// Live review requires a named region even for a single-site installation.
func CheckSource(ctx context.Context, p *Plan, sourceID string, current *device.Switch) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.bound == nil || sourceID == "" || p.source.Region == "" {
		return change.ErrInvalid
	}
	src, err := NewSource(current, p.source.VNI)
	if err != nil {
		return err
	}
	src.value.ID = sourceID
	if src.value != p.source {
		return change.ErrDrifted
	}
	return nil
}
