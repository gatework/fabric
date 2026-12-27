package cli

import (
	"context"
	"net/netip"
	"reflect"

	"github.com/gatework/netops/v2/authz"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/operator"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/review"
)

// guard holds what protects a change: who the operator is, what the
// authorization policy allows, and the leases shared with other tools.
type guard struct {
	actor   string
	devices map[netip.Addr]ndevice.Device
	allow   func(string, ndevice.Device) bool
	policy  *authz.CompiledPolicy
	leases  *lease.Manager
}

func newGuard(ctx context.Context, e env, authzPath string) (*guard, error) {
	policy, err := bootstrap.ReadAuthz(ctx, authzPath)
	if err != nil {
		return nil, err
	}
	leases, err := bootstrap.Leases(e.environ, e.home)
	if err != nil {
		return nil, err
	}
	actor, _ := e.lookup("USER")
	return &guard{actor: actor, policy: policy, leases: leases}, nil
}

// Bind the exact inventory used to build the dialer, including view and
// policy labels. Without an inventory no device can be authorized.
func (g *guard) bind(ctx context.Context, devices []ndevice.Device) {
	g.allow = operator.DeviceAuthorization(ctx)
	g.devices = make(map[netip.Addr]ndevice.Device, len(devices))
	for _, d := range devices {
		g.devices[d.Mgmt] = d.Clone()
	}
}

func (g *guard) authorize(perm authz.Permission) func(ndevice.Device) error {
	return func(d ndevice.Device) error {
		original, ok := g.devices[d.Mgmt]
		if !ok || d.Platform != original.Platform {
			return review.ErrTampered
		}
		d = original
		if g.allow != nil && !g.allow("fabric", d.Clone()) {
			return review.ErrTampered
		}
		if g.policy == nil {
			return nil
		}
		return g.policy.Authorize(g.actor, perm, d)
	}
}

// All workers read an immutable binding. A revoked policy or a replaced
// inventory member between the checkpoint and a command stops delivery.
func (g *guard) recheck(ctx context.Context, e env, b *review.Bundle, policyPath string, perm authz.Permission) func(ndevice.Device) error {
	peers := make(map[netip.Addr]ndevice.Device)
	items := b.IndexItems()
	for _, it := range b.Items {
		if peer := items[it.Member.VPCPeer]; peer != nil {
			peers[it.Plan.Target().Mgmt] = peer.Plan.Target().Clone()
		} else if it.Peer != nil {
			peers[it.Plan.Target().Mgmt] = it.Peer.Device.Clone()
		}
	}
	return func(d ndevice.Device) error {
		if b.ExecutionOwner != "cli" {
			return errExecutionOwner
		}
		ds, err := e.reviewedDevices(ctx, b)
		if err != nil {
			return err
		}
		if len(ds) != len(g.devices) {
			return review.ErrTampered
		}
		for _, current := range ds {
			if !reflect.DeepEqual(g.devices[current.Mgmt], current) {
				return review.ErrTampered
			}
		}
		policy, err := bootstrap.ReadAuthz(ctx, policyPath)
		if err != nil {
			return err
		}
		now := *g
		now.policy = policy
		if err := now.authorize(perm)(d); err != nil {
			return err
		}
		// View permission can be withdrawn even if both members remain
		// authorized for deployment. Use the freshly loaded policy here.
		if peer, ok := peers[d.Mgmt]; ok {
			if err := now.authorize(authz.PermView)(peer); err != nil {
				return err
			}
		}
		if b.RestoreHealth != nil {
			return now.authorize(authz.PermApprove)(d)
		}
		return nil
	}
}

func (g *guard) holder(purpose string) lease.Holder {
	return lease.Holder{Tool: "fabric", Actor: g.actor, Purpose: purpose}
}
