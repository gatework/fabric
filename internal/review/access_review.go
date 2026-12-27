package review

import (
	"fmt"
	"slices"

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
)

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

// CheckAccessNumbers checks the numbers claimed by new server bundles. An existing conforming
// bundle can receive a missing physical member without claiming its own ID.
func CheckAccessNumbers(sw *device.Switch, it *Item) error {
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

// AccessVPC reports whether a reviewed access member belongs to a vPC under creation or repair.
func AccessVPC(cfg *device.Config, it *Item) bool {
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

// For each changed vPC attachment, inspect the resulting bundle on both
// peers, including a peer that contributes no operations to the plan.
func checkAssignmentPeers(f *inventory.Fleet, b *Bundle, selected []*device.Switch) error {
	if len(b.Refused) != 0 {
		// Keep the original per-switch diagnostics. A refused batch can
		// neither be published nor deployed.
		return nil
	}
	ready := map[string]*device.Switch{}
	for _, sw := range selected {
		if sw.Configured() {
			ready[sw.Name] = sw
		}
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
				id := inventory.ObservedDevice(peer)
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
	if a.Kind != fabric.AttachVPC {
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
