package assure

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

var errComparisonEnvironment = errors.New("fabric: comparison requires the same environment")

// Compare the same operational rules under the same policy. In particular,
// the absence of a previously failing neighbor is not proof of recovery.
func compareObservations(ctx context.Context, assessor *check.Assessor, req CheckRequest, current check.Report) ([]assess.Transition, error) {
	policy, err := json.Marshal(req.Policy)
	if err != nil {
		return nil, err
	}
	digest := string(evidence.DigestOf(policy))
	if req.Previous.SourceEnvironment != req.Fleet.SourceEnvironment {
		return nil, errComparisonEnvironment
	}
	old := make(map[string]assess.Assessment)
	for _, sw := range req.Previous.Switches {
		if req.Region != "" && sw.Region != req.Region {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		a, err := assessor.Switch(ctx, sw)
		if err != nil {
			return nil, err
		}
		old[sw.Key()] = a
	}
	before := observations(req.Previous, old, digest)
	after := observations(req.Fleet, current.Switches, digest)
	return assess.Compare(before, after), nil
}

func observations(f *fleet.Fleet, assessed map[string]assess.Assessment, policy string) []assess.Observation {
	var out []assess.Observation
	byAddr := f.ByKey()
	for _, m := range f.Freshness {
		addr := m.Device.Mgmt.String()
		sw := byAddr[addr]
		a, ok := assessed[addr]
		if !ok || sw == nil || m.Receipt == nil || m.Device.ID == "" || m.Device.Platform == "" {
			continue
		}
		out = append(out, switchObservations(sw, m, a, policy)...)

	}
	return out
}

func switchObservations(sw *device.Switch, m cache.Freshness, a assess.Assessment, policy string) []assess.Observation {
	var out []assess.Observation
	key := cache.DeviceKey(m.Device, m.Device.Labels["view"])
	// A reused address alone cannot prove recovery for another device or view.
	if m.Receipt.DeviceKey() != key {
		return nil
	}
	ran := map[assess.RuleID]bool{}
	for _, r := range a.Rules {
		ran[r.Rule] = r.State == assess.RuleRan
	}
	type object struct {
		rule assess.RuleID
		id   string
	}
	issues := map[object]assess.Severity{}
	for _, finding := range a.Findings {
		issues[object{finding.Rule, finding.Subject.Key()}] = finding.Severity
	}
	// The command timestamp, not the oldest config or batch completion,
	// is the clock of the subject being compared.
	proofs := map[evidence.Dimension]cache.DimensionReceipt{}
	for _, d := range m.Receipt.Dimensions {
		proofs[d.Dimension] = d
	}
	degraded := m.Failure != "" || fleet.DegradedReceipt(m.Receipt)
	root := assess.NewSubject("device", key)
	if sw.Region != "" {
		root = root.Child("region", sw.Region)
	}
	add := func(id assess.RuleID, dim evidence.Dimension, subject assess.Subject, identified bool) {
		if !ran[id] || subject.Key() == "" {
			return
		}
		d := proofs[dim]
		status := "pass"
		sev, failed := issues[object{id, subject.Key()}]
		if failed {
			status = "fail"
		}
		if !identified || !d.Status.Complete() || d.Identity != cache.IdentityMatched || !d.Source.Available() || d.HasFallback() || degraded || slices.Contains(m.Stale, dim) {
			status = "unknown"
		}
		row := assess.Observation{DeviceKey: key, Rule: string(id), Subject: subject.ObjectKey("device"), Policy: policy, Status: status, ObservedAt: d.ObservedAt}
		if failed {
			row.Severity = sev.String()
		}
		out = append(out, row)
	}
	for _, n := range sw.State.BGP.Neighbors {
		add(check.RuleBGPSessionDown, device.DimBGP, root.Child("bgp_neighbor", n.Address), true)
		if n.Established && sw.Role.VTEP() {
			add(check.RuleBGPNoPrefixes, device.DimBGP, root.Child("bgp_neighbor", n.Address), true)
		}
	}
	for _, n := range sw.State.NVEPeers {
		add(check.RuleNVEPeerDown, device.DimNVEPeers, root.Child("nve_peer", n.Peer), true)
	}
	counts := make(map[fabric.VNI]int)
	for _, n := range sw.State.NVEVNIs {
		counts[n.VNI]++
	}
	for _, n := range sw.State.NVEVNIs {
		service, ok := vniService(root, n)
		add(check.RuleNVEVNIDown, device.DimNVEVNIs, service.Child("vni", n.VNI.String()), ok && n.VNI.Valid() && counts[n.VNI] == 1)
	}
	return out
}

// Reusing a VNI for another bridge domain or VRF cannot close an earlier
// incident. Keep the numeric VNI as the leaf to match existing rule findings.
func vniService(root assess.Subject, n device.NVEVNI) (assess.Subject, bool) {
	switch n.Layer {
	case "L2":
		if vlan, err := fabric.ParseVLAN(n.Domain); err == nil {
			return root.Child("vlan", vlan.String()), true
		}
	case "L3":
		if name := strings.TrimSpace(n.Domain); name != "" && name != "--" && name != "n/a" {
			return root.Child("vrf", string(evidence.DigestString(name))), true
		}
	}
	return root, false
}
