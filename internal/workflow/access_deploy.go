package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/plan"
	"github.com/gatework/fabric/provision"
	"github.com/gatework/fabric/vendors/nxos"
)

// observeProbes requires a successful, nonblank, understood response to each
// requested probe. An unavailable table cannot confirm port occupancy or health.
func observeProbes(ctx context.Context, sw Switch, obs *device.Switch, probes []nxos.Probe) error {
	if len(probes) == 0 {
		return nil
	}
	commands := make([]string, len(probes))
	for i, p := range probes {
		commands[i] = p.Command
	}
	outs, err := sw.Run(ctx, commands)
	if err != nil {
		return fmt.Errorf("workflow: observe switch: %w", err)
	}
	for _, p := range probes {
		body := outs[p.Command]
		if strings.TrimSpace(body) == "" {
			return fmt.Errorf("workflow: %s evidence missing", p.Dimension)
		}
		nxos.Observe(ctx, obs, p.Dimension, body)
		if !obs.Has(p.Dimension) {
			return fmt.Errorf("workflow: %s evidence is %s", p.Dimension, obs.Coverage.Status(p.Dimension))
		}
	}
	return nil
}

var errImpactIncreased = errors.New("workflow: more locally learned endpoints than the reviewed plan")

// verifyAccessPorts rechecks endpoint impact, physical ports and new bundle numbers
// against one collection. Optional CDP observations can still disprove idleness.
func verifyAccessPorts(ctx context.Context, sw Switch, cfg *device.Config, it *Item) error {
	if len(it.AccessTargets) == 0 && len(it.Impact.Disruptive) == 0 {
		return nil
	}
	dims := []evidence.Dimension{device.DimMACs}
	if len(it.AccessTargets) > 0 {
		dims = append(provision.AccessPortDimensions(""), device.DimCDP)
		if cfg.VPC != nil {
			dims = append(dims, device.DimVPC)
		}
	}
	probes := nxos.EffectiveProbes(cfg, dims)[1:]
	commands := make([]string, len(probes))
	for i, p := range probes {
		commands[i] = p.Command
	}
	outs, err := sw.Run(ctx, commands)
	if err != nil {
		// NX-OS may reject CDP when disabled. Require each mandatory table below.
		for _, code := range failure.Classify(err) {
			if code != failure.CodeRejected && code != failure.CodeUnsupported {
				return err
			}
		}
	}
	obs := &device.Switch{Identity: device.Identity{Name: it.Member.Name}, Config: cfg}
	obs.Coverage = obs.Coverage.With(device.DimConfig, evidence.StatusComplete)
	for _, p := range probes {
		if body := outs[p.Command]; strings.TrimSpace(body) != "" {
			nxos.Observe(ctx, obs, p.Dimension, body)
		}
	}
	n, err := countEndpoints(obs, it.Impact)
	if err != nil {
		return err
	}
	if n > it.Impact.Endpoints {
		return fmt.Errorf("%w: reviewed %d, observed %d", errImpactIncreased, it.Impact.Endpoints, n)
	}
	if len(it.AccessTargets) == 0 {
		return nil
	}
	if accessVPC(cfg, it) {
		if cfg.VPC == nil {
			return errPeerDrift
		}
		if err := checkLiveDomain(obs, cfg.VPC.ID); err != nil {
			return err
		}
	}
	ports := provision.ObserveAccessPorts(obs)
	for _, m := range it.AccessTargets {
		if err := ports.Check(m.Port, m.ExpectedMAC, m.ExpectedNeighbor); err != nil {
			return err
		}
	}
	return checkAccessNumbers(obs, it)
}

// accessGroups identifies bundle numbers from the reviewed physical port changes.
func accessGroups(it *Item) map[string]int {
	if len(it.AccessTargets) == 0 {
		return nil
	}
	targets := make(map[string]bool, len(it.AccessTargets))
	for _, t := range it.AccessTargets {
		targets[t.Port] = true
	}
	groups := map[string]int{}
	for _, op := range it.Ops {
		p, ok := op.(plan.PortOp)
		if ok && p.Want != nil && p.Want.ChannelGroup > 0 && targets[p.Interface] {
			groups[fabric.PortChannelName(p.Want.ChannelGroup)] = p.Want.ChannelGroup
		}
	}
	return groups
}

// Only newly created server bundles claim a number. An existing conforming
// bundle can receive a missing physical member without claiming its own ID.
func checkAccessNumbers(sw *device.Switch, it *Item) error {
	groups := accessGroups(it)
	if len(groups) == 0 {
		return nil
	}
	for _, op := range it.Ops {
		p, ok := op.(plan.PortOp)
		if ok && p.Have == nil && p.Want != nil && groups[p.Interface] > 0 {
			if err := provision.CheckAccessBundleNumber(sw, groups[p.Interface], p.Want.VPC != 0); err != nil {
				return err
			}
		}
	}
	return nil
}

// accessVPC reports whether a reviewed access member belongs to a vPC under creation or repair.
func accessVPC(cfg *device.Config, it *Item) bool {
	groups := accessGroups(it)
	if len(groups) == 0 {
		return false
	}
	for name := range groups {
		if cfg.Interfaces[name].VPC != 0 {
			return true
		}
	}
	for _, op := range it.Ops {
		p, ok := op.(plan.PortOp)
		if ok && p.Want != nil && p.Want.VPC != 0 && groups[p.Interface] > 0 {
			return true
		}
	}
	return false
}

// A peer with no operations has no execution record of its own. Verify its
// reviewed configuration and operational domain under the wave lease.
func checkUnchangedPeer(ctx context.Context, req DeployRequest, it *Item) error {
	if it.Peer == nil {
		return nil
	}
	p := it.Peer
	sw := req.Dial(p.Device.Mgmt)
	cfg, err := sw.Read(ctx)
	if err != nil {
		return err
	}
	if cfg == nil || !strings.EqualFold(cfg.Hostname, p.Hostname) || cfg.Fingerprint != string(p.Fingerprint) || cfg.VPC == nil || cfg.VPC.ID != p.Domain {
		return fmt.Errorf("%w: vPC peer %s no longer matches its reviewed baseline", errPeerDrift, p.Device.Name)
	}
	obs := &device.Switch{Config: cfg}
	if err := observeProbes(ctx, sw, obs, nxos.EffectiveProbes(cfg, []evidence.Dimension{device.DimVPC})[1:]); err != nil {
		return err
	}
	return checkLiveDomain(obs, p.Domain)
}

var errPeerDrift = errors.New("workflow: vPC peer drift")

func checkLiveDomain(sw *device.Switch, domain int) error {
	v := sw.State.VPC
	if !sw.Has(device.DimVPC) || v == nil || v.DomainID != domain || !v.PeerOK || !v.KeepaliveOK {
		return fmt.Errorf("%w: domain %d lacks healthy peer and keepalive evidence", errPeerDrift, domain)
	}
	return nil
}

// For each changed vPC attachment, inspect the resulting bundle on both
// peers, including a peer that contributes no operations to the plan.
func checkAssignmentPeers(f *Fleet, b *Bundle, selected []*device.Switch) error {
	ready := map[string]*device.Switch{}
	for _, sw := range selected {
		if sw.Configured() {
			ready[sw.Name] = sw
		}
	}
	for _, refusal := range b.Refused {
		delete(ready, refusal.Switch)
	}
	obs := provision.NewObservation(selected)
	final := map[string]*device.Config{}
	checked := map[*fabric.Attachment]bool{}
	for _, it := range b.Items {
		if len(it.AccessTargets) == 0 || it.Member.VPCPeer == "" {
			continue
		}
		r, _, _ := f.Intent.Locate(it.Member.Name)
		for _, a := range r.Attachments {
			if checked[a] || !touchesAccessPair(it, a) {
				continue
			}
			peer := ready[it.Member.VPCPeer]
			if peer == nil {
				return fmt.Errorf("workflow: %s: both vPC peers must be selected and pass planning (%s)", it.Member.Name, it.Member.VPCPeer)
			}
			if err := provision.VerifyAccessPair(r, obs, it.Member.Name); err != nil {
				return err
			}
			if err := checkPairBundles(r, a, b, ready, final); err != nil {
				return err
			}
			if _, planned := b.Item(peer.Name); !planned {
				id := (snapshotIdentity{}).observed(peer).device
				id.ID = peer.Name
				it.Peer = &PeerBaseline{Device: id, Hostname: peer.Config.Hostname, Fingerprint: evidence.Digest(peer.Config.Fingerprint), Domain: peer.Config.VPC.ID}
			}
			checked[a] = true
		}
	}
	return nil
}

func checkPairBundles(r *fabric.Region, a *fabric.Attachment, b *Bundle, ready map[string]*device.Switch, final map[string]*device.Config) error {
	for _, name := range a.Switches() {
		if final[name] == nil {
			base := ready[name]
			if base == nil {
				return fmt.Errorf("workflow: missing observed vPC member %s", name)
			}
			cfg := base.Config
			if member, ok := b.Item(name); ok {
				var err error
				cfg, err = plan.Simulate(cfg, member.Ops)
				if err != nil {
					return err
				}
			}
			final[name] = cfg
		}
		target, _ := r.Switch(name)
		if err := plan.CheckAccessBundle(r, target, a, final[name]); err != nil {
			return err
		}
	}
	return nil
}

func touchesAccessPair(it *Item, a *fabric.Attachment) bool {
	if a.Access == nil || a.Kind != fabric.AttachVPC {
		return false
	}
	for _, name := range a.Members[it.Member.Name] {
		port, _ := device.CanonicalInterface(name)
		if slices.ContainsFunc(it.AccessTargets, func(t plan.AccessTarget) bool { return t.Port == port }) {
			return true
		}
	}
	return false
}
