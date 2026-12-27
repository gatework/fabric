package assure

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/assess"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/status"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/fabric/observation"
)

// Status runs the assessment and summarizes health per switch and region.
func Status(ctx context.Context, req CheckRequest) (status.Report, check.Report, error) {
	groups := regionalSwitches(req.Fleet)
	inputs := make(map[string]status.Input)
	for name, switches := range groups {
		if req.Region == "" || req.Region == name {
			inputs[name] = status.Input{Name: name, Switches: switches, UnobservedRoles: req.Fleet.UnseenRoles(name)}
		}
	}
	hasObservations := len(inputs) > 0
	if req.Fleet.Intent != nil {
		for _, r := range req.Fleet.Intent.Regions {
			if req.Region != "" && req.Region != r.Name {
				continue
			}
			in := inputs[r.Name]
			in.Name, in.Intent = r.Name, r
			in.Expected = make([]*fabric.Switch, 0, len(r.Switches))
			for _, sw := range r.Switches {
				if req.Fleet.Selected(sw.Mgmt.Addr) {
					in.Expected = append(in.Expected, sw)
				}
			}
			if len(in.Switches) > 0 || len(in.Expected) > 0 {
				inputs[r.Name] = in
			}
		}
	}
	var rep check.Report
	if hasObservations || len(inputs) == 0 {
		var err error
		rep, err = Check(ctx, req)
		if err != nil {
			return status.Report{}, rep, err
		}
	}
	ordered := make([]status.Input, 0, len(inputs))
	for _, name := range slices.Sorted(maps.Keys(inputs)) {
		in := inputs[name]
		in.Findings = regionFindings(rep, req.Fleet, name)
		ordered = append(ordered, in)
	}
	return status.Build(ordered), rep, nil
}

func regionFindings(rep check.Report, f *inventory.Fleet, region string) []assess.Finding {
	out := append([]assess.Finding(nil), rep.Fabrics[region].Findings...)
	for _, sw := range f.Members(region) {
		out = append(out, rep.Switches[sw.Key()].Findings...)
	}
	return out
}

// Endpoints indexes hosts across every region of the fleet.
func Endpoints(f *inventory.Fleet) *endpoint.Index {
	groups := regionalSwitches(f)
	// A member without a capture still affects a negative lookup. The
	// selector, if present, bounds the expected inventory.
	if f.Intent != nil {
		observed := f.ByKey()
		for _, r := range f.Intent.Regions {
			for _, sw := range r.Switches {
				if sw.Role == fabric.RoleSpine || !f.Selected(sw.Mgmt.Addr) || observed[sw.Mgmt.String()] != nil {
					continue
				}
				groups[r.Name] = append(groups[r.Name], &device.Switch{
					Name: sw.Name, Mgmt: sw.Mgmt.Addr, Region: r.Name, Role: sw.Role})
			}
		}
	}
	var regions []endpoint.Region
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		domains := make(map[*device.Switch]map[fabric.VLAN]device.BridgeDomain, len(groups[name]))
		for _, sw := range groups[name] {
			domains[sw] = observation.BridgeDomains(sw)
		}
		peers, expected := declaredPeers(f, name)
		regions = append(regions, endpoint.Region{Name: name, Switches: groups[name], Domains: domains, Peers: peers, ExpectedDomains: expected})
	}
	return endpoint.Build(regions)
}

func declaredPeers(f *inventory.Fleet, name string) (map[string]string, map[string]int) {
	peers := map[string]string{}
	domains := map[string]int{}
	if f.Intent != nil {
		if ir, ok := f.Intent.Region(name); ok {
			for _, p := range ir.VPCPairs {
				a, b := p.Members[0].Switch, p.Members[1].Switch
				peers[a], peers[b] = b, a
				domains[a], domains[b] = p.Domain, p.Domain
			}
		}
	}
	return peers, domains
}

// Topology audits the cabling of every intent region.
func Topology(f *inventory.Fleet, region string) []topology.Audit {
	var out []topology.Audit
	if f.Intent == nil {
		return nil
	}
	for _, r := range f.Intent.Regions {
		if region == "" || r.Name == region {
			out = append(out, topology.Run(r, f.Members(r.Name)))
		}
	}
	return out
}

// Capacity measures every region of the fleet.
func Capacity(f *inventory.Fleet, region string, lim capacity.Limits) []capacity.Region {
	var out []capacity.Region
	for _, name := range f.Regions() {
		if region != "" && name != region {
			continue
		}
		var ir *fabric.Region
		if f.Intent != nil {
			ir, _ = f.Intent.Region(name)
		}
		out = append(out, capacity.Compute(name, ir, f.Members(name), lim))
	}
	return out
}

// SwitchDetail is everything known about one switch: its health, its
// fabric uplinks, its control-plane sessions and its findings.
type SwitchDetail struct {
	Switch  *device.Switch       `json:"-"`
	Health  status.Switch        `json:"health"`
	Links   []topology.LinkCheck `json:"links"`
	Uplinks *topology.Uplinks    `json:"uplinks,omitempty"`
	// Downlinks is set for a spine; AtRisk lists the VTEPs that lost
	// redundancy towards it.
	Downlinks *topology.SpineLoad `json:"downlinks,omitempty"`
	AtRisk    []topology.Uplinks  `json:"at_risk,omitempty"`
	// Topology is the region's audit the switch belongs to.
	Topology topology.Audit `json:"-"`
	// Findings are the switch's own findings and the region findings
	// that name it, most severe first.
	Findings []assess.Finding `json:"findings"`
	// Peers names the switches by router ID and VTEP address, so that
	// sessions read as names.
	Peers map[string]string `json:"-"`
}

// Inspect builds the detail of one switch.
func Inspect(ctx context.Context, req CheckRequest, name string) (SwitchDetail, error) {
	sw, err := req.Fleet.Switch(name)
	if err != nil {
		return SwitchDetail{}, err
	}
	req.Region = sw.Region
	health, rep, err := Status(ctx, req)
	if err != nil {
		return SwitchDetail{}, err
	}
	d := SwitchDetail{Switch: sw, Peers: peerNames(req.Fleet, sw.Region)}
	for _, r := range health.Regions {
		if i := slices.IndexFunc(r.Switches, func(s status.Switch) bool { return s.Name == sw.Name }); i >= 0 {
			d.Health = r.Switches[i]
		}
	}
	for _, f := range regionFindings(rep, req.Fleet, sw.Region) {
		if Names(f.Subject, sw.Name) {
			d.Findings = append(d.Findings, f)
		}
	}
	slices.SortStableFunc(d.Findings, func(a, b assess.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	for _, a := range Topology(req.Fleet, sw.Region) {
		d.Topology = a
		for _, c := range a.Links {
			if c.A.Switch == sw.Name || c.B.Switch == sw.Name {
				d.Links = append(d.Links, c)
			}
		}
		if i := slices.IndexFunc(a.Uplinks, func(u topology.Uplinks) bool { return u.Switch == sw.Name }); i >= 0 {
			d.Uplinks = &a.Uplinks[i]
		}
		if i := slices.IndexFunc(a.SpineLoads, func(s topology.SpineLoad) bool { return s.Switch == sw.Name }); i >= 0 {
			d.Downlinks = &a.SpineLoads[i]
			for _, u := range a.AtRisk() {
				if slices.Contains(u.Lost, sw.Name) {
					d.AtRisk = append(d.AtRisk, u)
				}
			}
		}
	}
	return d, nil
}

// peerNames maps the region's router IDs and VTEP addresses to switch
// names.
func peerNames(f *inventory.Fleet, region string) map[string]string {
	out := map[string]string{}
	if f.Intent != nil {
		if r, ok := f.Intent.Region(region); ok {
			for _, s := range r.Switches {
				if s.RouterID.IsValid() {
					out[s.RouterID.String()] = s.Name
				}
				if s.VTEP.IsValid() {
					out[s.VTEP.String()] = s.Name
				}
			}
		}
	}
	for _, peer := range f.Members(region) {
		if peer.Config == nil {
			continue
		}
		if a, ok := peer.Config.VTEPAddress(); ok {
			out[a.String()] = peer.Name
		}
	}
	return out
}

// Names reports whether a finding subject names the switch.
func Names(s assess.Subject, name string) bool {
	for _, p := range s.Parts() {
		if p.Kind == "switch" && p.Key == name {
			return true
		}
	}
	return false
}

// Maintenance assesses what breaks while one switch is out of service.
func Maintenance(f *inventory.Fleet, name string) (maintenance.Report, error) {
	sw, err := f.Switch(name)
	if err != nil {
		return maintenance.Report{}, err
	}
	if f.Intent == nil {
		return maintenance.Report{}, fmt.Errorf("workflow: maintenance needs the intent")
	}
	r, ok := f.Intent.Region(sw.Region)
	if !ok {
		return maintenance.Report{}, fmt.Errorf("workflow: no region %q", sw.Region)
	}
	audits := Topology(f, sw.Region)
	if len(audits) == 0 {
		return maintenance.Report{}, fmt.Errorf("workflow: no topology for %q", sw.Region)
	}
	return maintenance.Assess(r, audits[0], f.Members(sw.Region), name)
}

// Trace verifies the forwarding path between two endpoints.
func Trace(f *inventory.Fleet, from, to string) (reach.Trace, error) {
	return TraceScoped(f, from, to, "", "")
}

// TraceScoped applies independent routing scopes to the same historical fleet.
func TraceScoped(f *inventory.Fleet, from, to, srcVRF, dstVRF string) (reach.Trace, error) {
	return PathFabric(f).TraceScoped(from, to, srcVRF, dstVRF)
}

// PathFabric builds one endpoint index for scoped traces and candidate evidence.
func PathFabric(f *inventory.Fleet) reach.Fabric {
	var audits []topology.Audit
	for _, name := range f.Regions() {
		audits = append(audits, Topology(f, name)...)
	}
	return reach.Fabric{Index: Endpoints(f), Switches: f.Switches, Audits: audits}
}
