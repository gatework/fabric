package review

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/vendors/nxos"
)

// PrepareAssignment resolves all connections against the same fleet. A refusal
// on any target prevents the whole application from producing a usable plan.
func PrepareAssignment(ctx context.Context, fleet *inventory.Fleet, snapshot evidence.Digest, sheet provision.AssignmentSheet, record governance.Record, now time.Time) (*Provisioned, error) {
	if fleet == nil || fleet.Intent == nil {
		return nil, ErrNoIntent
	}
	out, err := ProvisionContext(ctx, ProvisionRequest{Intent: fleet.Intent, Fleet: fleet, Snapshot: snapshot, Request: sheet, Change: record, Now: now})
	if err != nil {
		return nil, err
	}
	if len(out.Unobserved) != 0 {
		return nil, fmt.Errorf("workflow: missing configurations for %s", strings.Join(out.Unobserved, ", "))
	}
	b := out.Bundle
	if b == nil {
		return nil, fmt.Errorf("workflow: no observed assignment targets")
	}
	if err := b.RefusalError(); err != nil {
		return nil, err
	}
	if len(b.Items)+b.Unchanged != len(out.Result.Affected) {
		return nil, fmt.Errorf("workflow: not all assignment targets were planned")
	}
	for _, it := range b.Items {
		sw, err := fleet.Switch(it.Member.Name)
		if err != nil {
			return nil, err
		}
		if err := verifyWiring(ctx, sw.Config, it.Ops, out.Result.Extensions, sw.Name); err != nil {
			return nil, fmt.Errorf("workflow: %s: %w", sw.Name, err)
		}
	}
	b.Wiring = out.Result.Wiring
	b.ID, err = BundleID(b)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SaveAssignment publishes the reviewed wiring and intent under the same lock
// used by the other provisioning commands.
func SaveAssignment(ctx context.Context, intentPath, plans string, original []byte, out *Provisioned) (ProvisionReceipt, error) {
	if out == nil || out.Bundle == nil {
		return ProvisionReceipt{}, fmt.Errorf("workflow: assignment has no reviewed plan")
	}
	return SaveProvision(ctx, intentPath, plans, original, out.Intent, out.Bundle)
}

// checkPlacement verifies that only the reviewed additions can satisfy an
// otherwise missing VLAN. Provisioning and ordinary drift repair never acquire
// implicit permission to expand a server network.
func checkPlacement(placements []provision.Placement, r *fabric.Region, s *fabric.Switch, cfg *device.Config, ops []plan.Op) error {
	var networks []*fabric.Network
	var tenants []*fabric.Tenant
	for _, p := range placements {
		if p.Switch != s.Name {
			continue
		}
		n, ok := r.Network(p.VLAN)
		if !ok || !r.Carries(n, s) {
			return fmt.Errorf("%w: undeclared placement", plan.ErrUnsafe)
		}
		if id, ok := r.VNIOf(n); !ok || id != p.VNI {
			return fmt.Errorf("%w: inconsistent VNI", plan.ErrUnsafe)
		}
		networks = append(networks, n)
		if t, ok := r.Tenant(n.Tenant); ok && !slices.Contains(tenants, t) {
			tenants = append(tenants, t)
		}
	}
	if len(networks) == 0 {
		return plan.CheckAccessVLANs(r, s, cfg)
	}
	scope := &fabric.Region{Fabric: r.Fabric, Numbering: r.Numbering, Networks: networks, Tenants: tenants}
	want := plan.Compile(scope, s)
	allowed := make(map[plan.Ref]bool)
	for _, op := range plan.Diff(want, cfg, plan.Options{}) {
		if op.Action() == plan.ActionCreate {
			allowed[op.Ref()] = true
		}
	}
	for _, op := range ops {
		if _, port := op.(plan.PortOp); port {
			continue
		}
		if f, ok := op.(plan.FeatureOp); ok && f.Name == "lacp" && f.Enable {
			continue
		}
		if op.Action() != plan.ActionCreate || !allowed[op.Ref()] {
			return fmt.Errorf("%w: operation outside network extension %s", plan.ErrUnsafe, op.Ref())
		}
	}
	projected, err := plan.Simulate(cfg, ops)
	if err != nil {
		return err
	}
	if err := want.ValidateTarget(projected); err != nil {
		return err
	}
	if missing := plan.Diff(want, projected, plan.Options{}); len(missing) != 0 {
		return fmt.Errorf("%w: network extension lacks %s", plan.ErrPrerequisite, missing[0].Ref())
	}
	return plan.CheckAccessVLANs(r, s, projected)
}

// verifyWiring limits a placement delta to new service objects. All commands,
// including the service portion, have already passed full replay in planSwitch.
func verifyWiring(ctx context.Context, cfg *device.Config, ops []plan.Op, placements []provision.Placement, name string) error {
	extended := slices.ContainsFunc(placements, func(p provision.Placement) bool { return p.Switch == name })
	if !extended {
		return nxos.VerifyAccessCommands(ctx, cfg, ops)
	}
	var ports []plan.Op
	for _, op := range ops {
		switch op.(type) {
		case plan.PortOp:
			ports = append(ports, op)
		default:
			if o, ok := op.(plan.FeatureOp); ok && o.Name == "lacp" {
				ports = append(ports, op)
				continue
			}
			if op.Action() != plan.ActionCreate {
				return fmt.Errorf("%w: cannot modify %s for wiring", plan.ErrUnsafe, op.Ref())
			}
			switch op.(type) {
			case plan.VLANOp, plan.SVIOp, plan.EVPNOp, plan.NVEMemberOp, plan.VRFOp, plan.BGPVRFOp, plan.FeatureOp, plan.SettingOp:
			default:
				return fmt.Errorf("%w: unexpected placement operation %s", plan.ErrUnsafe, op.Ref())
			}
		}
	}
	return nxos.VerifyAccessCommands(ctx, cfg, ports)
}
