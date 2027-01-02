package check

import (
	"slices"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// The assessment engine accepts one coverage map for the whole catalog.
// Scope its internal requirement keys to the switches a regional rule reads.
// Its public metadata, verification commands and missing dimensions use the
// original device dimension names.
type regionalRequirement struct {
	dimension evidence.Dimension
	scope     evidenceScope
}

type evidenceScope string

const (
	vtepScope       evidenceScope = "vteps"
	routedScope     evidenceScope = "routed"
	regressionScope evidenceScope = "previous"
)

func (r regionalRequirement) key() evidence.Dimension {
	if r.scope == "" {
		return r.dimension
	}
	return evidence.Dimension(string(r.scope) + "." + string(r.dimension))
}

func requirement(id assess.RuleID, dim evidence.Dimension) regionalRequirement {
	r := regionalRequirement{dimension: dim}
	switch id {
	case RuleVLANMapping, RuleVNIGateway, RuleAnycastMAC, RuleL3VNI, RuleVTEPReachability, RuleTemplateNames:
		r.scope = vtepScope
	case RuleRRSessions:
		r.scope = routedScope
		if dim == device.DimBGP {
			r.scope = vtepScope
		}
	case RuleRegression:
		r.scope = regressionScope
	}
	return r
}

func (r regionalRequirement) includes(role fabric.Role) bool {
	if !role.Valid() {
		return true
	}
	switch r.scope {
	case vtepScope:
		return role.VTEP()
	case regressionScope:
		if r.dimension == device.DimNVEPeers {
			return role.VTEP()
		}
		return role != fabric.RoleOOB
	case routedScope:
		return role != fabric.RoleOOB
	default:
		return true
	}
}

func (r regionalRequirement) status(f *Fabric, absent []*fabric.Switch) evidence.Status {
	if len(f.Switches) == 0 {
		return evidence.StatusNotRequested
	}
	if slices.ContainsFunc(f.UnobservedRoles, r.includes) {
		return evidence.StatusNotRequested
	}
	for _, sw := range absent {
		if r.includes(sw.Role) {
			return evidence.StatusNotRequested
		}
	}
	for _, sw := range f.Switches {
		if !r.includes(sw.Role) {
			continue
		}
		dim := r.dimension
		if dim == device.DimCDP {
			if len(sw.Discovery().Conflicts) > 0 {
				return evidence.StatusPartial
			}
			if src := sw.NeighborSource(); src != "" {
				dim = src
			}
		}
		if s := sw.Coverage.Status(dim); !s.Complete() {
			return s
		}
		if r.scope == regressionScope && f.Previous != nil {
			prev := f.Previous[sw.Key()]
			if prev == nil {
				return evidence.StatusNotRequested
			}
			if s := prev.Coverage.Status(r.dimension); !s.Complete() {
				return s
			}
		}
	}
	return evidence.StatusComplete
}

func (f *Fabric) absentMembers() []*fabric.Switch {
	if f.Intent == nil {
		return nil
	}
	seen := make(map[string]bool, len(f.Switches))
	for _, sw := range f.Switches {
		seen[sw.Name] = true
	}
	var absent []*fabric.Switch
	for _, sw := range f.Intent.Switches {
		if !seen[sw.Name] {
			absent = append(absent, sw)
		}
	}
	return absent
}

type regionalRule struct {
	assess.Rule[*Fabric]
	meta assess.Meta
}

func (r regionalRule) Meta() assess.Meta { return r.meta }

func regionalCatalog() (*assess.Catalog[*Fabric], map[evidence.Dimension]regionalRequirement, error) {
	rules := FabricRules()
	requirements := make(map[evidence.Dimension]regionalRequirement)
	for i, rule := range rules {
		meta := rule.Meta()
		req := make([]evidence.Dimension, 0, len(meta.Requires))
		for _, dim := range meta.Requires {
			r := requirement(meta.ID, dim)
			key := r.key()
			requirements[key] = r
			req = append(req, key)
		}
		meta.Requires = req
		rules[i] = regionalRule{rule, meta}
	}
	c, err := assess.NewCatalog(rules...)
	return c, requirements, err
}
