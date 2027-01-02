package deploy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/rollout"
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

var errImpactIncreased = errors.New("workflow: unreviewed local endpoints in affected networks or ports")

// verifyAccessPorts rechecks endpoint impact, physical ports and new bundle numbers
// against one collection. Discovery evidence is required for every access target.
func verifyAccessPorts(ctx context.Context, sw Switch, cfg *device.Config, it *review.Item) error {
	if len(it.AccessTargets) == 0 && len(it.Impact.Disruptive) == 0 {
		return nil
	}
	dims := []evidence.Dimension{device.DimMACs}
	if len(it.AccessTargets) > 0 {
		dims = append(provision.AccessPortDimensions(), nxos.DiscoveryDimension(cfg))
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
	obs := &device.Switch{Name: it.Member.Name, Config: cfg}
	obs.Coverage = obs.Coverage.With(device.DimConfig, evidence.StatusComplete)
	for _, p := range probes {
		if body := outs[p.Command]; strings.TrimSpace(body) != "" {
			nxos.Observe(ctx, obs, p.Dimension, body)
		}
	}
	ids, err := review.AffectedEndpoints(obs, it.Impact)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, found := slices.BinarySearch(it.EndpointIDs, id); !found {
			return fmt.Errorf("%w: reviewed %d, observed %d", errImpactIncreased, it.Impact.Endpoints, len(ids))
		}
	}
	if len(it.AccessTargets) == 0 {
		return nil
	}
	if review.AccessVPC(cfg, it) {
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
	return review.CheckAccessNumbers(obs, it)
}

// Both members are leased, but only this wave's member may be written.
// Compare an earlier wave with its verified readback, not its original plan.
func checkDeploymentPeer(ctx context.Context, req Request, it *review.Item) error {
	// Acquiring the wave leases and starting the journal can outlive a grant.
	if err := req.checkPermissions(it); err != nil {
		return err
	}
	if peer := req.itemsByName[it.Member.VPCPeer]; peer != nil {
		return checkPlannedPeer(ctx, req, peer, createsPeerLink(it) && createsPeerLink(peer))
	}
	// A peer with no operations has no execution record of its own.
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

func checkPlannedPeer(ctx context.Context, req Request, peer *review.Item, forming bool) error {
	sw := req.Dial(peer.Plan.Target().Mgmt)
	cfg, err := sw.Read(ctx)
	if err != nil {
		return err
	}
	prior, done := req.verified[peer.Member.Name]
	expected := peer.Plan.Baseline()
	if done {
		expected = prior.observed
	}
	if cfg == nil || !peer.MatchesHostname(cfg.Hostname) || !expected.Valid() || plan.Fingerprint(cfg) != expected {
		return errPeerDrift
	}
	current, err := health(ctx, sw, cfg, peer, req.Bundle)
	if err != nil {
		return err
	}
	if current.HasVPC && !current.VPCPeerOK && !forming {
		return errPeerDrift
	}
	if done && (prior.After == nil || len(rollout.Gate(*prior.After, current)) != 0) {
		return errPeerDrift
	}
	if !done && review.AccessVPC(cfg, peer) {
		// Avoid creating one half of a bundle when its other leg
		// is already occupied. Its own wave checks again before writing.
		return verifyAccessPorts(ctx, sw, cfg, peer)
	}
	return nil
}

var errPeerDrift = errors.New("workflow: vPC peer drift")

func checkLiveDomain(sw *device.Switch, domain int) error {
	v := sw.State.VPC
	if !sw.Has(device.DimVPC) || !v.ReadyForChange(sw.Config) || v.DomainID != domain {
		return fmt.Errorf("%w: domain %d lacks healthy peer, peer-link, keepalive, consistency or member evidence", errPeerDrift, domain)
	}
	return nil
}
