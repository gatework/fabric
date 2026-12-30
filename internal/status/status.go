package status

import (
	"cmp"
	"math"
	"net/netip"
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// Level is a health verdict.
type Level uint8

// Levels, worst last except Unknown, which means "not evidenced".
const (
	LevelUnknown Level = iota
	LevelHealthy
	LevelDegraded
	LevelFailed
)

// String returns the Chinese label.
func (l Level) String() string {
	switch l {
	case LevelHealthy:
		return "正常"
	case LevelDegraded:
		return "降级"
	case LevelFailed:
		return "故障"
	case LevelUnknown:
		return "未知"
	default:
		return "未知"
	}
}

// Code returns the stable identifier used in machine-readable results.
func (l Level) Code() string {
	switch l {
	case LevelHealthy:
		return "healthy"
	case LevelDegraded:
		return "degraded"
	case LevelFailed:
		return "failed"
	case LevelUnknown:
		return "unknown"
	default:
		return "unknown"
	}
}

// MarshalText encodes the label.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Ratio is how many of the expected items are up. Known is false when the
// evidence was incomplete; Total zero means nothing is expected.
type Ratio struct {
	Up    int  `json:"up"`
	Total int  `json:"total"`
	Known bool `json:"known"`
	// NVE only. Missing needs a complete table and expected set. Down is
	// an explicit observation and remains useful in partial evidence.
	Missing int `json:"missing,omitempty"`
	Down    int `json:"down,omitempty"`
	// VNI rows outside member vni and rows with unavailable configuration
	// are independent of the configured denominator. Each Down counts once.
	OutsideConfigDown int `json:"outside_config_down,omitempty"`
	UnclassifiedDown  int `json:"unclassified_down,omitempty"`
}

func (r Ratio) hasFailures() bool {
	return r.Missing+r.Down+r.OutsideConfigDown+r.UnclassifiedDown > 0
}

func (r Ratio) value() (float64, bool) {
	if !r.Known || r.Total == 0 {
		return 0, false
	}
	return float64(min(r.Up, r.Total)) / float64(r.Total), true
}

// Switch is one switch's health.
type Switch struct {
	Name       string               `json:"name"`
	Region     string               `json:"region"`
	Role       fabric.Role          `json:"role,omitzero"`
	NVEPeers   Ratio                `json:"nve_peers"`
	Sessions   Ratio                `json:"evpn_sessions"`
	OSPF       Ratio                `json:"ospf"`
	VNIs       Ratio                `json:"vnis"`
	VPC        Ratio                `json:"vpc"`
	VPCMembers VPCMemberSummary     `json:"vpc_members,omitzero"`
	Bundles    Ratio                `json:"bundles"`
	Findings   map[string]int       `json:"findings"`
	Drift      int                  `json:"intent_drift"`
	Baseline   int                  `json:"baseline_drift"`
	Score      int                  `json:"score"`
	Level      Level                `json:"level"`
	LevelCode  string               `json:"level_code"`
	Missing    []evidence.Dimension `json:"missing,omitempty"`
}

// Region aggregates its switches.
type Region struct {
	Name     string         `json:"name"`
	Switches []Switch       `json:"switches"`
	Levels   map[string]int `json:"levels"`
	// Worst and Mean are the lowest and the average known switch scores.
	Worst     int    `json:"worst"`
	Mean      int    `json:"mean"`
	Level     Level  `json:"level"`
	LevelCode string `json:"level_code"`
}

// Report is every region's health.
type Report struct {
	Regions    []Region         `json:"regions"`
	VPCMembers VPCMemberSummary `json:"vpc_members,omitzero"`
}

// VPCMemberSummary counts observed local legs, not services or vPC domains.
// DegradedNA is the subset of degraded legs with no applicable consistency check.
type VPCMemberSummary struct {
	Degraded   int `json:"degraded"`
	DegradedNA int `json:"degraded_consistency_na"`
	Unhealthy  int `json:"unhealthy"`
}

func vpcMembers(sw *device.Switch) VPCMemberSummary {
	var s VPCMemberSummary
	if sw.State.VPC == nil || !sw.Has(device.DimVPC) {
		return s
	}
	for _, m := range sw.State.VPC.Members {
		switch {
		case m.Degraded():
			s.Degraded++
			if m.ConsistencyNA {
				s.DegradedNA++
			}
		case !m.Forwarding():
			s.Unhealthy++
		}
	}
	return s
}

// Incomplete checks the selected roster independently of the rule engine.
func (r Report) Incomplete() bool {
	for _, region := range r.Regions {
		for _, sw := range region.Switches {
			if sw.Level == LevelUnknown || len(sw.Missing) > 0 {
				return true
			}
		}
	}
	return false
}

// Input is what one region's health is computed from.
type Input struct {
	UnobservedRoles []fabric.Role // unobserved peers without declared addresses
	Name            string
	Intent          *fabric.Region
	Switches        []*device.Switch
	// Expected is the selected inventory. A nil slice uses all switches in Intent.
	Expected []*fabric.Switch
	// Findings are the assessment findings; each is attributed to the
	// switch named in its subject.
	Findings []assess.Finding
}

// Build computes the report.
func Build(regions []Input) Report {
	var rep Report
	for _, in := range regions {
		r := region(in)
		for _, sw := range r.Switches {
			rep.VPCMembers.Degraded += sw.VPCMembers.Degraded
			rep.VPCMembers.DegradedNA += sw.VPCMembers.DegradedNA
			rep.VPCMembers.Unhealthy += sw.VPCMembers.Unhealthy
		}
		rep.Regions = append(rep.Regions, r)
	}
	return rep
}

func region(in Input) Region {
	r := Region{Name: in.Name, Levels: map[string]int{}}
	p := expectedPeers(in)
	byName := findingsBySwitch(in.Findings)
	seen := make(map[string]bool, len(in.Switches))
	total, known := 0, 0
	r.Worst = 100
	for _, sw := range in.Switches {
		seen[sw.Name] = true
		s := health(in, sw, p, byName[sw.Name])
		s.LevelCode = s.Level.Code()
		r.Switches = append(r.Switches, s)
		r.Levels[s.Level.String()]++
		if s.Level != LevelUnknown {
			total += s.Score
			known++
			r.Worst = min(r.Worst, s.Score)
			r.Level = max(r.Level, s.Level)
		}
	}
	expected := in.Expected
	if expected == nil && in.Intent != nil {
		expected = in.Intent.Switches
	}
	for _, sw := range expected {
		if !seen[sw.Name] {
			r.Switches = append(r.Switches, Switch{Name: sw.Name, Region: in.Name, Role: sw.Role, Level: LevelUnknown, LevelCode: LevelUnknown.Code(), Missing: []evidence.Dimension{device.DimConfig}})
			r.Levels[LevelUnknown.String()]++
		}
	}
	if r.Level == LevelHealthy && r.Levels[LevelUnknown.String()] > 0 {
		r.Level = LevelUnknown
	}
	r.LevelCode = r.Level.Code()
	slices.SortFunc(r.Switches, func(a, b Switch) int { return cmp.Or(cmp.Compare(a.Score, b.Score), cmp.Compare(a.Name, b.Name)) })
	if known == 0 {
		r.Worst = 0
		return r
	}
	r.Mean = total / known
	return r
}

func findingsBySwitch(fs []assess.Finding) map[string][]assess.Finding {
	out := map[string][]assess.Finding{}
	for _, f := range fs {
		for _, p := range slices.Backward(f.Subject.Parts()) {
			if p.Kind == "switch" {
				out[p.Key] = append(out[p.Key], f)
				break
			}
		}
	}
	return out
}

// Expected peers include declared devices outside the acquisition scope. A
// switch without declared addresses falls back to its observed configuration.
func expectedPeers(in Input) peers {
	p := peers{vteps: map[string]netip.Addr{}, spines: map[string]bool{}, vtepIDs: map[string]bool{}}
	p.ospf = device.IndexOSPF(in.Intent, in.Switches)
	declaredIDs := p.declaredAddresses(in.Intent)
	for _, sw := range in.Switches {
		if sw.Config == nil {
			p.missing(sw.Role, !declaredIDs[sw.Name], !p.vteps[sw.Name].IsValid())
			continue
		}
		if !declaredIDs[sw.Name] && sw.Config.BGP != nil && sw.Config.BGP.RouterID != "" {
			p.addRouterID(sw.Role, sw.Config.BGP.RouterID)
		}
		if sw.Role.VTEP() && !p.vteps[sw.Name].IsValid() {
			if a, ok := sw.Config.VTEPAddress(); ok {
				p.vteps[sw.Name] = a
			} else {
				p.unknownVTEPs = true
			}
		}
	}
	for _, role := range in.UnobservedRoles {
		p.missing(role, true, true)
	}
	if in.Intent != nil {
		observed := map[string]bool{}
		for _, sw := range in.Switches {
			observed[sw.Name] = sw.Configured()
		}
		for _, sw := range in.Intent.Switches {
			if !observed[sw.Name] {
				p.missing(sw.Role, !declaredIDs[sw.Name], !p.vteps[sw.Name].IsValid())
			}
		}
	}
	return p
}

// peers is what a switch is expected to peer with.
type peers struct {
	ospf                                        device.OSPFLinks
	unknownSpines, unknownVTEPIDs, unknownVTEPs bool
	vteps                                       map[string]netip.Addr
	spines                                      map[string]bool
	vtepIDs                                     map[string]bool
}

func (p *peers) missing(role fabric.Role, routerID, vtep bool) {
	if role == fabric.RoleSpine || !role.Valid() {
		p.unknownSpines = p.unknownSpines || routerID
	}
	if role.VTEP() || !role.Valid() {
		p.unknownVTEPIDs = p.unknownVTEPIDs || routerID
		p.unknownVTEPs = p.unknownVTEPs || vtep
	}
}

func (p *peers) addRouterID(role fabric.Role, id string) {
	switch {
	case role == fabric.RoleSpine:
		p.spines[id] = true
	case role.VTEP():
		p.vtepIDs[id] = true
	}
}

func (p *peers) declaredAddresses(intent *fabric.Region) map[string]bool {
	declaredIDs := map[string]bool{}
	if intent == nil {
		return declaredIDs
	}
	for _, sw := range intent.Switches {
		if sw.RouterID.IsValid() {
			declaredIDs[sw.Name] = true
			p.addRouterID(sw.Role, sw.RouterID.String())
		}
		if sw.Role.VTEP() && sw.VTEP.IsValid() {
			p.vteps[sw.Name] = sw.VTEP.Addr
		}
	}
	for _, pair := range intent.VPCPairs {
		if pair.AnycastVTEP.IsValid() {
			for _, member := range pair.Members {
				p.vteps[member.Switch] = pair.AnycastVTEP.Addr
			}
		}
	}
	return declaredIDs
}

func health(in Input, sw *device.Switch, p peers, findings []assess.Finding) Switch {
	s := Switch{Name: sw.Name, Region: in.Name, Role: sw.Role, Findings: map[string]int{}}
	for _, d := range device.Dimensions() {
		if st := sw.Coverage.Status(d); !st.Complete() && (st != evidence.StatusNotRequested || neededForHealth(sw, d)) {
			s.Missing = append(s.Missing, d)
		}
	}
	has := sw.Has
	if sw.Role.VTEP() {
		s.NVEPeers = nvePeers(sw, p.vteps, !p.unknownVTEPs && has(device.DimNVEPeers))
		s.Sessions = sessionsTo(sw, p.spines, len(p.spines), !p.unknownSpines && has(device.DimBGP))
	} else {
		s.NVEPeers = Ratio{Known: sw.Role.Valid()}
		s.Sessions = Ratio{Known: sw.Role.Valid()}
		if sw.Role == fabric.RoleSpine {
			s.Sessions = sessionsTo(sw, p.vtepIDs, len(p.vtepIDs), !p.unknownVTEPIDs && has(device.DimBGP))
		}
	}
	// Roles guide collection, but cannot invalidate an actual NVE row.
	s.VNIs = vnis(sw, has(device.DimNVEVNIs))
	s.OSPF = p.ospfRatio(in.Intent, sw)
	s.VPC = vpc(sw, has(device.DimVPC))
	if !s.VPC.Known && s.VPC.Total > 0 && !slices.Contains(s.Missing, device.DimVPC) {
		s.Missing = append(s.Missing, device.DimVPC)
	}
	s.Bundles = bundles(sw, has(device.DimPortChannels))
	s.VPCMembers = vpcMembers(sw)
	for _, f := range findings {
		s.Findings[f.Severity.String()]++
		switch f.Rule {
		case "fabric.intent_drift":
			s.Drift++
		case "fabric.baseline_drift":
			s.Baseline++
		}
	}
	s.Score, s.Level = score(s)
	if s.Level == LevelHealthy {
		switch {
		case s.VPCMembers.Degraded+s.VPCMembers.Unhealthy > 0 || s.NVEPeers.hasFailures() || s.VNIs.hasFailures() || s.OSPF.hasFailures():
			s.Level = LevelDegraded
		case !s.VPC.Known && s.VPC.Total > 0 || sw.Role.VTEP() && !s.NVEPeers.Known || !s.OSPF.Known && s.OSPF.Total > 0:
			s.Level = LevelUnknown
		}
	}
	return s
}

// A missing applicable probe leaves health unknown even on config-only backups.
func neededForHealth(sw *device.Switch, d evidence.Dimension) bool {
	switch d {
	case device.DimConfig:
		return true
	case device.DimInterfaces:
		return sw.Role == fabric.RoleOOB
	case device.DimNVEPeers:
		return sw.Role.VTEP()
	case device.DimNVEVNIs:
		return sw.Role.VTEP() || len(sw.State.NVEVNIs) > 0 || sw.Config != nil && sw.Config.NVE != nil && len(sw.Config.NVE.Members) > 0
	case device.DimBGP:
		return sw.Role == fabric.RoleSpine || sw.Role.VTEP()
	case device.DimOSPF:
		return sw.Config != nil && len(sw.Config.OSPF) > 0
	case device.DimVPC:
		return sw.Config != nil && sw.Config.VPC != nil
	case device.DimPortChannels:
		if sw.Config != nil {
			for _, i := range sw.Config.Interfaces {
				if i.Kind == device.KindPortChannel {
					return true
				}
			}
		}
	}
	return false
}

func nvePeers(sw *device.Switch, vteps map[string]netip.Addr, known bool) Ratio {
	own := vteps[sw.Name]
	want := make(map[netip.Addr]bool, len(vteps))
	for _, a := range vteps {
		if a.IsValid() && a != own {
			want[a] = true
		}
	}
	r := Ratio{Total: len(want), Known: known}
	for _, p := range sw.State.NVEPeers {
		a, err := netip.ParseAddr(p.Peer)
		if err != nil {
			r.Known = false
			continue
		}
		if !want[a] {
			continue
		}
		delete(want, a)
		switch {
		case p.Up:
			r.Up++
		case p.State == "Down":
			r.Down++
		default:
			r.Known = false
		}
	}
	if r.Known {
		r.Missing = len(want)
	}
	return r
}

func sessionsTo(sw *device.Switch, peers map[string]bool, want int, known bool) Ratio {
	up := map[string]bool{}
	for _, n := range sw.State.BGP.Neighbors {
		if n.Established && peers[n.Address] {
			up[n.Address] = true
		}
	}
	return Ratio{Up: len(up), Total: want, Known: known}
}

func vnis(sw *device.Switch, known bool) Ratio {
	if !neededForHealth(sw, device.DimNVEVNIs) {
		return Ratio{Known: sw.Role.Valid()}
	}
	configured := sw.Configured()
	var members map[fabric.VNI]device.NVEMember
	if configured && sw.Config.NVE != nil {
		members = sw.Config.NVE.Members
	}
	r := Ratio{Total: len(members), Known: known && configured}
	// The NX-OS parser excludes duplicate VNIs. [UC] describes a missing
	// VLAN binding and says nothing about membership under interface nve.
	for _, v := range sw.State.NVEVNIs {
		_, expected := members[v.VNI]
		switch {
		case v.Up:
			if expected {
				r.Up++
			}
		case v.State != "Down":
			r.Known = false
		case !configured:
			r.UnclassifiedDown++
		case expected:
			r.Down++
		default:
			r.OutsideConfigDown++
		}
	}
	if r.Known {
		r.Missing = r.Total - r.Up - r.Down
	}
	return r
}

// ospfRatio counts full underlay adjacencies against the declared links, or
// against all adjacencies when the underlay is not managed.
func (p *peers) ospfRatio(intent *fabric.Region, sw *device.Switch) Ratio {
	r := Ratio{Known: sw.Has(device.DimOSPF)}
	if intent == nil || intent.Underlay == nil {
		for _, n := range sw.State.OSPF {
			r.Total++
			if n.Full {
				r.Up++
			}
		}
		return r
	}
	for _, link := range intent.LinksOf(sw.Name) {
		r.Total++
		a := p.ospf.CheckBoth(link.Local, link.Remote)
		switch {
		case a.Reason != "" && !a.Unknown():
			r.Down++
		case a.Unknown():
			r.Known = false
		default:
			r.Up++
		}
	}
	return r
}

func vpc(sw *device.Switch, known bool) Ratio {
	v := sw.State.VPC
	if v == nil && (sw.Config == nil || sw.Config.VPC == nil) {
		return Ratio{Known: known}
	}
	r := Ratio{Total: 1}
	if known && sw.Configured() {
		state := v.DomainHealth(sw.Config)
		if state == device.VPCReady && v.MemberBindingHealth(sw.Config) != device.VPCReady {
			return r
		}
		r.Known = state != device.VPCUnknown
		if state == device.VPCReady {
			r.Up = 1
		}
	}
	return r
}

func bundles(sw *device.Switch, known bool) Ratio {
	r := Ratio{Known: known}
	for _, pc := range sw.State.PortChannels {
		if !pc.Up {
			continue
		}
		for _, m := range pc.Members {
			r.Total++
			if m.Bundled {
				r.Up++
			}
		}
	}
	return r
}

// Weights of findings against the 40 compliance points.
func penalty(sev string) float64 {
	switch sev {
	case "critical":
		return 20
	case "high":
		return 8
	case "medium":
		return 3
	case "low":
		return 1
	default:
		return 0
	}
}

// score is 60 points of control plane (the mean of known indicators) and
// 40 of compliance (minus weighted findings); see ADR 0009.
func score(s Switch) (int, Level) {
	var sum float64
	n := 0
	for _, r := range []Ratio{s.NVEPeers, s.Sessions, s.OSPF, s.VNIs, s.VPC, s.Bundles} {
		if v, ok := r.value(); ok {
			sum += v
			n++
		}
	}
	if n == 0 && len(s.Missing) > 0 {
		return 0, LevelUnknown
	}
	control := 60.0
	if n > 0 {
		control = 60 * sum / float64(n)
	}
	compliance := 40.0
	for sev, count := range s.Findings {
		compliance -= penalty(sev) * float64(count)
	}
	total := int(math.Round(control + max(compliance, 0)))
	return total, levelOf(total, s.Findings["critical"] > 0)
}

func levelOf(score int, critical bool) Level {
	switch {
	case critical || score < 60:
		return LevelFailed
	case score < 90:
		return LevelDegraded
	default:
		return LevelHealthy
	}
}
