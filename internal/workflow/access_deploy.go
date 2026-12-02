package workflow

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/evidence"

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

func verifyAccessPorts(ctx context.Context, sw Switch, cfg *device.Config, name string, members []plan.AccessTarget) error {
	if len(members) == 0 {
		return nil
	}
	dims := []evidence.Dimension{device.DimInterfaces, device.DimMACs}
	if slices.ContainsFunc(members, func(m plan.AccessTarget) bool { return m.ExpectedNeighbor != "" }) {
		dims = append(dims, device.DimCDP)
	}
	obs := &device.Switch{Identity: device.Identity{Name: name}, Config: cfg}
	obs.Coverage = obs.Coverage.With(device.DimConfig, evidence.StatusComplete)
	if err := observeProbes(ctx, sw, obs, nxos.EffectiveProbes(cfg, dims)[1:]); err != nil {
		return err
	}
	for _, m := range members {
		if err := provision.CheckAccessPort(obs, m.Port, m.ExpectedMAC, m.ExpectedNeighbor); err != nil {
			return err
		}
	}
	return nil
}

// A replan of a saved vPC needs both peers, including a peer already conforming.
func checkAssignmentPeers(f *Fleet, b *Bundle, selected []*device.Switch) error {
	ok := map[string]bool{}
	for _, sw := range selected {
		ok[sw.Name] = sw.Configured()
	}
	for _, r := range b.Refused {
		ok[r.Switch] = false
	}
	checked := map[string]bool{}
	obs := provision.NewObservation(selected)
	for _, it := range b.Items {
		if len(it.AccessTargets) == 0 || it.Member.VPCPeer == "" || checked[it.Member.Name] {
			continue
		}
		r, _, _ := f.Intent.Locate(it.Member.Name)
		if !touchesAccessPair(it, r) {
			continue
		}
		if !ok[it.Member.VPCPeer] {
			return fmt.Errorf("workflow: %s: both vPC peers must be selected and pass planning (%s)", it.Member.Name, it.Member.VPCPeer)
		}
		if err := provision.VerifyAccessPair(r, obs, it.Member.Name); err != nil {
			return err
		}
		checked[it.Member.Name], checked[it.Member.VPCPeer] = true, true
	}
	return nil
}

func touchesAccessPair(it *Item, r *fabric.Region) bool {
	for _, a := range r.Attachments {
		if a.Access == nil || a.Kind != fabric.AttachVPC {
			continue
		}
		for _, member := range it.AccessTargets {
			if slices.Contains(a.Members[it.Member.Name], member.Port) {
				return true
			}
		}
	}
	return false
}

// A general replan may include other intent or baseline drift. Parse back the
// server-port operations and their LACP dependency independently of that drift.
func verifyAccessChanges(ctx context.Context, cfg *device.Config, d *plan.Desired, targets []plan.AccessTarget, ops []plan.Op) error {
	if len(targets) == 0 {
		return nil
	}
	ports := map[string]bool{}
	for _, t := range targets {
		ports[t.Port] = true
		if group := d.Ports[t.Port].ChannelGroup; group > 0 {
			ports[fabric.PortChannelName(group)] = true
		}
	}
	var subset []plan.Op
	for _, op := range ops {
		switch o := op.(type) {
		case plan.PortOp:
			if ports[o.Interface] {
				subset = append(subset, op)
			}
		case plan.FeatureOp:
			if o.Enable && o.Name == "lacp" {
				subset = append(subset, op)
			}
		}
	}
	return nxos.VerifyAccessCommands(ctx, cfg, subset)
}
