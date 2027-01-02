package provision

import (
	"errors"
	"maps"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

// AccessScope restricts automatic assignment to an existing, named overlay.
// An empty switch allows all matching targets; for dual attachment it pins
// one member of the registered pair, never an arbitrary second switch.
type AccessScope struct {
	Network, Region, Tenant, Switch string
	VLAN, VPCDomain                 int
	Dual                            bool
}

// NetworkChoice disambiguates names before any device can be selected.
type NetworkChoice struct {
	Region string      `json:"region"`
	Name   string      `json:"name"`
	Tenant string      `json:"tenant,omitempty"`
	VLAN   fabric.VLAN `json:"vlan"`
}

// PortChoice accounts for observed physical ports on one target. Counts
// describe disjoint exclusions; a port is never chosen on negative evidence.
type PortChoice struct {
	Switch   string               `json:"switch"`
	Plane    string               `json:"plane,omitempty"`
	Port     string               `json:"port,omitempty"`
	Idle     int                  `json:"idle"`
	Excluded map[string]int       `json:"excluded,omitempty"`
	Missing  []evidence.Dimension `json:"missing_dimensions,omitempty"`
	Reason   string               `json:"reason,omitempty"`
}

// AccessCandidate describes a single switch or a registered vPC pair.
type AccessCandidate struct {
	Domain   int          `json:"vpc_domain,omitempty"`
	Targets  []PortChoice `json:"targets"`
	Eligible bool         `json:"eligible"`
	Reason   string       `json:"reason,omitempty"`
}

// Recommendation is advisory. Only a unique candidate is submitted to
// the same complete assignment and plan checks used for explicit wiring.
type Recommendation struct {
	State      string            `json:"state"`
	Reason     string            `json:"reason"`
	Networks   []NetworkChoice   `json:"networks,omitempty"`
	Candidates []AccessCandidate `json:"candidates,omitempty"`
}

// Recommend resolves a name to existing placement and concrete ports without
// mutating the intent. Ambiguous or unproven targets yield an empty sheet.
func (q AccessScope) Recommend(in *fabric.Intent, obs *Observation, link AccessLink) (Recommendation, AssignmentSheet) {
	report := Recommendation{Networks: q.matchingNetworks(in)}
	switch len(report.Networks) {
	case 0:
		report.State, report.Reason = "network_not_found", "范围内无此网络，请核对网络名称、区域、租户和 VLAN。"
		return report, AssignmentSheet{}
	case 1:
		link.VLANs = report.Networks[0].VLAN.String()
	default:
		report.State, report.Reason = "network_ambiguous", "网络名称重复，请用 --region、--tenant 或 --vlan 限定唯一网络。"
		return report, AssignmentSheet{}
	}
	choiceNetwork := report.Networks[0]
	region, _ := in.Region(choiceNetwork.Region)
	network, _ := region.Network(choiceNetwork.VLAN)
	if !report.checkProfile(region, link, choiceNetwork.VLAN) {
		return report, AssignmentSheet{}
	}
	if obs == nil {
		obs = NewObservation(nil)
	}
	b := newBatch(in, nil, obs.inventory(in))
	var choice AccessLink
	eligible := 0
	gap := false
	consider := func(domain int, names []string) {
		if q.Switch != "" && !slices.Contains(names, q.Switch) || q.VPCDomain != 0 && q.VPCDomain != domain {
			return
		}
		c, l := b.evaluateAccess(region, network, link, domain, names)
		gap = gap || slices.ContainsFunc(c.Targets, func(p PortChoice) bool { return len(p.Missing) > 0 })
		report.Candidates = append(report.Candidates, c)
		if c.Eligible {
			choice = l
			eligible++
		}
	}
	if q.Dual {
		for _, p := range region.VPCPairs {
			consider(p.Domain, p.Names())
		}
	} else {
		for _, s := range region.VTEPs() {
			consider(0, []string{s.Name})
		}
	}
	switch eligible {
	case 0:
		report.State, report.Reason = "no_eligible_target", "范围内无符合条件的目标，请核对网络落点、接入平面、空闲口和快照证据。"
		if len(report.Candidates) == 0 {
			report.Reason = "没有匹配的设备或已登记的 vPC 组，请核对交换机和域编号。"
		} else if gap {
			report.Reason = "没有可确认的接入目标。先核对已有快照，确需补采时先取得授权，仅补齐所列设备的缺失维度，再用 --snapshot 指定新快照重新预览。"
		}
	case 1:
		report.State, report.Reason = "selected", "仅一组目标符合网络落点和快照校验，按接口自然顺序选取有明确空闲证据的首个端口。"
		return report, AssignmentSheet{Links: []AccessLink{choice}}
	default:
		report.State, report.Reason = "targets_ambiguous", "多个目标符合条件，请用 --switch 或 --plane 限定范围。"
		if q.Dual {
			report.Reason = "多个 vPC 组符合条件，请用 --vpc-domain、--switch 或 --plane 限定范围。"
		}
	}
	return report, AssignmentSheet{}
}

// A name-based recommendation proposes one network. Never silently replace
// a profile's VLAN set or override a declared access policy to make it fit.
func (r *Recommendation) checkProfile(region *fabric.Region, link AccessLink, vlan fabric.VLAN) bool {
	if link.Profile == "" {
		return true
	}
	p, ok := region.Profile(link.Profile)
	if !ok {
		r.State, r.Reason = "profile_not_found", "目标区域没有此接入模板，请核对 --profile。"
		return false
	}
	if len(p.Networks) > 0 && (len(p.Networks) != 1 || p.Networks[0] != vlan) {
		r.State, r.Reason = "profile_conflict", "接入模板的 VLAN 与所选单一网络不一致。请更换模板，多网络接线请用接线表重新预览。"
		return false
	}
	if link.Mode != "" && link.Mode != p.Mode.String() || p.MTU != 0 && link.MTU != 0 && link.MTU != p.MTU ||
		link.Edge != nil && *link.Edge != p.Edge {
		r.State, r.Reason = "profile_conflict", "接入参数与模板的端口模式、MTU 或边缘端口设置冲突，请核对 --profile 后重新预览。"
		return false
	}
	return true
}

func (q AccessScope) matchingNetworks(in *fabric.Intent) []NetworkChoice {
	var choices []NetworkChoice
	for _, r := range in.Regions {
		if q.Region != "" && q.Region != r.Name {
			continue
		}
		for _, n := range r.Networks {
			if q.Network == "" || n.Name != q.Network || q.Tenant != "" && n.Tenant != q.Tenant || q.VLAN != 0 && int(n.VLAN) != q.VLAN {
				continue
			}
			choices = append(choices, NetworkChoice{Region: r.Name, Name: n.Name, Tenant: n.Tenant, VLAN: n.VLAN})
		}
	}
	return choices
}

func (b assignmentBatch) evaluateAccess(r *fabric.Region, n *fabric.Network, l AccessLink, domain int, names []string) (AccessCandidate, AccessLink) {
	c := AccessCandidate{Domain: domain}
	l.Kind, l.Members = "port", nil
	if domain != 0 {
		l.Kind = "vpc"
	}
	for _, name := range names {
		p := b.selectPort(r, n, l.Plane, name, domain != 0)
		c.Targets = append(c.Targets, p)
		if p.Port == "" {
			c.Reason = "target_unavailable"
		}
		l.Members = append(l.Members, AccessMember{Switch: name, Port: p.Port})
	}
	if c.Reason != "" {
		return c, AccessLink{}
	}
	if domain != 0 {
		switch {
		case c.Targets[0].Plane != c.Targets[1].Plane:
			c.Reason = "plane_mismatch"
		case VerifyAccessPair(r, b.obs, names[0]) != nil:
			c.Reason = "vpc_unverified"
		default:
			id, err := b.bundleNumber(r, names, l.PortChannel)
			if err != nil || slices.ContainsFunc(names, func(name string) bool {
				return CheckAccessBundleNumber(b.obs.byName[name], id, true) != nil
			}) {
				c.Reason = "bundle_unavailable"
			}
		}
	}
	c.Eligible = c.Reason == ""
	return c, l
}

func (b assignmentBatch) selectPort(r *fabric.Region, n *fabric.Network, plane, name string, dual bool) PortChoice {
	p := PortChoice{Switch: name}
	sw, ok := r.Switch(name)
	if !ok || !sw.Role.VTEP() || !r.Carries(n, sw) {
		p.Reason = "outside_placement"
		return p
	}
	p.Plane = sw.Labels["plane"]
	if plane != "" && plane != p.Plane {
		p.Reason = "plane_mismatch"
		return p
	}
	target, err := observedTarget(r, b.obs, name)
	if err != nil {
		p.Reason = "identity_unverified"
		if errors.Is(err, ErrNotFound) {
			p.Missing = missingAccessDimensions(nil, dual)
		}
		return p
	}
	p.Missing = missingAccessDimensions(target, dual)
	if placeNetwork(&Result{}, r, sw, target.Config, n.VLAN, false) != nil {
		p.Reason = "network_unverified"
		return p
	}
	ports := ObserveAccessPorts(target)
	p.Excluded = make(map[string]int)
	for _, port := range slices.SortedFunc(maps.Keys(target.Config.Interfaces), device.ComparePorts) {
		if target.Config.Interfaces[port].Kind != device.KindEthernet || !physicalPort(port) {
			continue
		}
		if b.occupied[jack{name, port}] {
			p.Excluded["intent_reserved"]++
			continue
		}
		if reason := portExclusion(ports.Check(port, "", "")); reason != "" {
			p.Excluded[reason]++
			continue
		}
		p.Idle++
		if p.Port == "" {
			p.Port = port
		}
	}
	if len(p.Missing) > 0 {
		p.Reason, p.Port = "incomplete_evidence", ""
	} else if p.Idle == 0 {
		p.Reason = "no_idle_port"
	}
	return p
}

func missingAccessDimensions(sw *device.Switch, dual bool) []evidence.Dimension {
	required := append([]evidence.Dimension{device.DimConfig}, AccessPortDimensions()...)
	if dual {
		required = append(required, device.DimVPC)
	}
	if sw == nil || sw.NeighborSource() == "" {
		required = append(required, device.DimLLDP)
	}
	return slices.DeleteFunc(required, func(d evidence.Dimension) bool {
		return sw != nil && sw.Has(d) && (d != device.DimVPC || sw.State.VPC != nil)
	})
}

func portExclusion(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrActive):
		return "not_idle"
	case errors.Is(err, ErrInUse):
		return "configured"
	case errors.Is(err, errMissingDiscovery):
		return "neighbor_missing"
	case errors.Is(err, errNeighborConflict):
		return "neighbor_conflict"
	case errors.Is(err, ErrConflict):
		return "no_independent_link"
	default:
		return "incomplete_evidence"
	}
}
