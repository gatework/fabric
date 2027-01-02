package check

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/topology"
)

// Fabric is the evidence of one region, with the expectations it is
// checked against.
type Fabric struct {
	UnobservedRoles []fabric.Role // known peers missing from both the observations and intent
	Name            string
	Switches        []*device.Switch
	// Intent is the region's declared state; nil skips intent drift.
	Intent *fabric.Region
	// Baseline is the golden configuration; nil skips baseline drift.
	Baseline *baseline.Profile
	// Previous holds the last collection by switch key; nil skips
	// regression rules.
	Previous map[string]*device.Switch

	auditOnce sync.Once
	audit     topology.Audit
}

// Topology returns the cabling audit, computed once.
func (f *Fabric) Topology() topology.Audit {
	f.auditOnce.Do(func() {
		r := f.Intent
		if r == nil {
			r = &fabric.Region{Name: f.Name}
		}
		f.audit = topology.Run(r, f.Switches)
	})
	return f.audit
}

// Coverage is complete for a dimension only when every switch observed
// it completely.
func (f *Fabric) Coverage() evidence.Coverage {
	absent := f.absentMembers()
	out := evidence.Coverage{}
	for _, dim := range device.Dimensions() {
		r := regionalRequirement{dimension: dim}
		out = out.With(dim, r.status(f, absent))
	}
	return out
}

// VTEPs returns the leaf and border switches.
func (f *Fabric) VTEPs() []*device.Switch {
	var out []*device.Switch
	for _, sw := range f.Switches {
		if sw.Role.VTEP() {
			out = append(out, sw)
		}
	}
	return out
}

// ByRole returns the switches with role.
func (f *Fabric) ByRole(role fabric.Role) []*device.Switch {
	var out []*device.Switch
	for _, sw := range f.Switches {
		if sw.Role == role {
			out = append(out, sw)
		}
	}
	return out
}

func switchSubject(sw *device.Switch) assess.Subject {
	s := assess.NewSubject("switch", sw.Name)
	if sw.Region != "" {
		s = assess.NewSubject("region", sw.Region).Child("switch", sw.Name)
	}
	return s
}

func fabricSubject(f *Fabric) assess.Subject { return assess.NewSubject("region", f.Name) }

// Report is the assessment of every fabric and switch.
type Report struct {
	Transitions []assess.Transition          `json:"transitions,omitempty"`
	Fabrics     map[string]assess.Assessment `json:"fabrics"`
	Switches    map[string]assess.Assessment `json:"switches"`
}

// Findings returns every finding, fabric findings first, in name order.
func (r Report) Findings() []assess.Finding {
	var out []assess.Finding
	for _, name := range slices.Sorted(maps.Keys(r.Fabrics)) {
		out = append(out, r.Fabrics[name].Findings...)
	}
	for _, name := range slices.Sorted(maps.Keys(r.Switches)) {
		out = append(out, r.Switches[name].Findings...)
	}
	return out
}

// Incomplete reports whether any enabled rule was skipped or failed.
func (r Report) Incomplete() bool {
	for _, a := range r.Fabrics {
		if a.Incomplete() {
			return true
		}
	}
	for _, a := range r.Switches {
		if a.Incomplete() {
			return true
		}
	}
	return false
}

// Assessor runs both catalogs under one policy.
type Assessor struct {
	switches     *assess.Engine[*device.Switch]
	fabrics      *assess.Engine[*Fabric]
	requirements map[evidence.Dimension]regionalRequirement
}

// NewAssessor builds the catalogs and validates policy against them.
// Rule IDs in policy that belong to neither catalog are rejected.
func NewAssessor(policy assess.Policy, verify assess.VerifyCommands) (*Assessor, error) {
	sc, err := assess.NewCatalog(SwitchRules()...)
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	fc, requirements, err := regionalCatalog()
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	if err := policy.Check(sc.IDs(), fc.IDs()); err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	o := assess.Options{Verify: verify, Partial: true}
	se, err := assess.NewEngine(sc, policy, o)
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	fe, err := assess.NewEngine(fc, policy, o)
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	return &Assessor{switches: se, fabrics: fe, requirements: requirements}, nil
}

// Run assesses every fabric and its switches.
func (a *Assessor) Run(ctx context.Context, fabrics []*Fabric) (Report, error) {
	rep := Report{Fabrics: map[string]assess.Assessment{}, Switches: map[string]assess.Assessment{}}
	for _, f := range fabrics {
		res, err := a.Fabric(ctx, f)
		rep.Fabrics[f.Name] = res
		if err != nil {
			return rep, fmt.Errorf("check: fabric %s: %w", f.Name, err)
		}
		for _, sw := range f.Switches {
			res, err := a.Switch(ctx, sw)
			rep.Switches[sw.Key()] = res
			if err != nil {
				return rep, fmt.Errorf("check: switch %s: %w", sw.Name, err)
			}
		}
	}
	return rep, nil
}

// Fabric assesses one fabric with the fabric catalog. It is safe to call
// concurrently.
func (a *Assessor) Fabric(ctx context.Context, f *Fabric) (assess.Assessment, error) {
	absent := f.absentMembers()
	entries := make(map[evidence.Dimension]evidence.Status, len(a.requirements))
	for key, r := range a.requirements {
		entries[key] = r.status(f, absent)
	}
	cov, err := evidence.NewCoverage(entries)
	if err != nil {
		return assess.Assessment{}, err
	}
	result, err := a.fabrics.Run(ctx, f, cov)
	for _, run := range result.Rules {
		for i, key := range run.Missing {
			run.Missing[i] = a.requirements[key].dimension
		}
	}
	return result, err
}

// Switch assesses one switch with the switch catalog. It is safe to call
// concurrently.
func (a *Assessor) Switch(ctx context.Context, sw *device.Switch) (assess.Assessment, error) {
	// The legacy scale requirement represents one complete discovery table.
	// Only the assessment gate uses this alias. Observations keep their protocol.
	cov := sw.Coverage
	if len(sw.Discovery().Conflicts) > 0 {
		cov = cov.With(device.DimCDP, evidence.StatusPartial)
	} else if sw.Has(device.DimLLDP) {
		cov = cov.With(device.DimCDP, evidence.StatusComplete)
	}
	result, err := a.switches.Run(ctx, sw, cov)
	if err == nil && sw.Configured() && sw.Has(device.DimVPC) && (sw.State.VPC != nil || sw.Config.VPC != nil) {
		// Retain observed faults. An unproven binding cannot support a
		// positive member verdict, even if every decoded row is up.
		unbound := sw.State.VPC.MemberBindingHealth(sw.Config) != device.VPCReady
		unverified := unbound || vpcEvidenceMissing(sw)
		for i := range result.Rules {
			run := &result.Rules[i]
			memberRule := run.Rule == RuleVPCMemberUnhealthy || run.Rule == RuleVPCMemberDegraded
			if (unverified && run.Rule == RuleVPCUnhealthy || unbound && memberRule) && run.State == assess.RuleRan && run.Findings == 0 {
				run.State = assess.RuleSkipped
				run.Reason = assess.ReasonInsufficientEvidence
				run.Missing = []evidence.Dimension{device.DimVPC}
			}
		}
	}
	return result, err
}

// RuleIDs lists every rule identifier, switch rules first.
func RuleIDs() []assess.RuleID {
	var out []assess.RuleID
	for _, r := range SwitchRules() {
		out = append(out, r.Meta().ID)
	}
	for _, r := range FabricRules() {
		out = append(out, r.Meta().ID)
	}
	return out
}
