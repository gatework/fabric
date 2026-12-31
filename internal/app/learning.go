package app

import (
	"slices"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/netops/v2/evidence"
)

// LearningGroup counts table rows, never distinct endpoints or access ports.
// No raw identifiers or inferred VTEP ownership cross the suite boundary.
type LearningGroup struct {
	Region, VRF, Status     string
	VLAN, VNI               int
	Local, Remote, Peer     int
	First, Last             time.Time
	ConfigFirst, ConfigLast time.Time
	NVEFirst, NVELast       time.Time
	Partial                 bool
}

func (report *FirstHopReport) learn(q FirstHopRequest, region string, g *taskRegion, proofs map[string][]taskProof) {
	if len(g.switches) == 0 {
		return
	}
	result := g.endpointGroups(q.Target, region, q.VRF, q.VLAN, q.VNI)
	partial := g.partial || result.Status == "incomplete" || slices.ContainsFunc(result.Coverage, func(v endpoint.RegionCoverage) bool { return v.Complete < v.Total })
	if len(result.Groups) == 0 {
		return
	}
	mappings := nveMappings(g.switches)
	// LookupGrouped orders bridges by region and VRF. Finish each shared
	// claim before publishing even the first of its local row counts.
	groups := result.Groups
	for len(groups) > 0 {
		n := 1
		if groups[0].SharedIPConflict {
			for n < len(groups) && groups[n].SharedIPConflict && groups[n].VRF == groups[0].VRF {
				n++
			}
		}
		report.learnClaim(groups[:n], partial, g.ids, mappings, proofs)
		groups = groups[n:]
		if report.MoreLearning {
			return
		}
	}
}

func (report *FirstHopReport) learnClaim(groups []endpoint.Group, partial bool, ids map[string]string, mappings map[string]map[fabric.VLAN]bool, proofs map[string][]taskProof) {
	start := len(report.Learning)
	claim := LearningGroup{Partial: partial}
	for _, group := range groups {
		claim.Local, claim.Remote, claim.Peer = 0, 0, 0
		for _, rows := range [][]endpoint.Location{group.Attached, group.Remote} {
			for _, l := range rows {
				claim.record(l, proofs[ids[l.Switch]], mappings[l.Switch][l.VLAN])
			}
		}
		if len(report.Learning) >= 8 {
			report.MoreLearning = true
			continue
		}
		report.Learning = append(report.Learning, LearningGroup{
			Region: group.Region, VRF: group.VRF, VLAN: int(group.VLAN), VNI: int(group.VNI), Status: group.Status,
			Local: claim.Local, Remote: claim.Remote, Peer: claim.Peer,
		})
	}
	for i := start; i < len(report.Learning); i++ {
		row := &report.Learning[i]
		row.First, row.Last, row.Partial = claim.First, claim.Last, claim.Partial
		row.ConfigFirst, row.ConfigLast = claim.ConfigFirst, claim.ConfigLast
		row.NVEFirst, row.NVELast = claim.NVEFirst, claim.NVELast
		if claim.Status == "incomplete" {
			row.Status = claim.Status
		}
	}
}

// BridgeDomains merges a complete L2 NVE row only for its own VLAN.
// An old row for an unrelated VLAN must not suppress a valid binding.
func nveMappings(switches []*device.Switch) map[string]map[fabric.VLAN]bool {
	out := make(map[string]map[fabric.VLAN]bool)
	for _, sw := range switches {
		if !sw.Has(device.DimNVEVNIs) {
			continue
		}
		for _, v := range sw.State.NVEVNIs {
			if v.Layer != "L2" {
				continue
			}
			vlan, err := fabric.ParseVLAN(v.Domain)
			if err != nil || vlan == 0 {
				continue
			}
			if out[sw.Name] == nil {
				out[sw.Name] = map[fabric.VLAN]bool{}
			}
			out[sw.Name][vlan] = true
		}
	}
	return out
}

func includeLearningClock(first, last *time.Time, records []taskProof, dim evidence.Dimension) bool {
	i := slices.IndexFunc(records, func(p taskProof) bool { return p.dim == dim })
	if i < 0 || records[i].proof.at.IsZero() {
		return false
	}
	at := records[i].proof.at
	if first.IsZero() || at.Before(*first) {
		*first = at
	}
	if at.After(*last) {
		*last = at
	}
	return true
}

// A binding enriched from another table still counts once. Retain every
// contributing clock, separating configuration, runtime and location ages.
func (g *LearningGroup) record(l endpoint.Location, records []taskProof, nve bool) {
	next := *g
	if l.Source == "" || !includeLearningClock(&next.First, &next.Last, records, l.Source) ||
		l.PortSource != "" && !includeLearningClock(&next.First, &next.Last, records, l.PortSource) ||
		!includeLearningClock(&next.ConfigFirst, &next.ConfigLast, records, device.DimConfig) ||
		nve && !includeLearningClock(&next.NVEFirst, &next.NVELast, records, device.DimNVEVNIs) {
		g.Partial = true
		g.Status = "incomplete"
		return
	}
	*g = next
	switch {
	case l.PeerLearned:
		g.Peer++
	case l.Local:
		g.Local++
	case l.VTEP != "":
		g.Remote++
	default:
		g.Partial = true
	}
}
