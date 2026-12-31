package endpoint

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// Group is one bridge candidate. IP ownership conflicts span all bridges
// of the same routing domain, while attachment verification stays local.
type Group struct {
	Result

	// SharedIPConflict depends on all matching bridges in this VRF.
	SharedIPConflict bool `json:"-"`

	Region string      `json:"region"`
	VRF    string      `json:"vrf,omitempty"`
	VNI    fabric.VNI  `json:"vni,omitempty"`
	VLAN   fabric.VLAN `json:"vlan,omitempty"`
}

// RegionCoverage reports binding-table coverage within the selected roster.
// A complete MAC-IP search does not establish local port ownership.
type RegionCoverage struct {
	Region   string   `json:"region"`
	Total    int      `json:"total"`
	Complete int      `json:"complete"`
	Missing  []string `json:"missing,omitempty"`
}

// GroupedResult retains local verdicts even when global ownership is ambiguous.
type GroupedResult struct {
	Query    string           `json:"query"`
	Status   string           `json:"status"`
	Groups   []Group          `json:"groups"`
	Coverage []RegionCoverage `json:"coverage"`
}

// LookupGrouped resolves once, then partitions the filtered evidence. A
// repeated IP across tenants must not mask a duplicate within one tenant.
func (x *Index) LookupGrouped(query string, scope Scope) GroupedResult {
	res, unresolved := x.lookup(query, scope)
	addr, err := netip.ParseAddr(query)
	byIP := err == nil
	out := GroupedResult{
		Query: query, Status: res.Status, Groups: []Group{},
		Coverage: x.bindingCoverage(scope, byIP, unresolved),
	}
	groups := map[segment]*Group{}
	claims := ipClaims{}
	for _, rows := range [][]Location{res.Attached, res.Remote} {
		if byIP {
			claims.addRows(rows)
		}
		for _, l := range rows {
			k := l.segment()
			g := groups[k]
			if g == nil {
				g = &Group{Region: k.region, VRF: k.vrf, VNI: k.vni, VLAN: l.VLAN}
				g.Query = query
				groups[k] = g
			}
			if g.VLAN != l.VLAN {
				g.VLAN = 0 // local VLAN translations are not a shared selector
			}
			g.MACs = append(g.MACs, l.MAC)
			if l.Local {
				g.Attached = append(g.Attached, l)
			} else {
				g.Remote = append(g.Remote, l)
			}
		}
	}
	messages := map[scopedIP]string{}
	for k, c := range claims {
		if len(c.others) != 0 {
			messages[k] = c.conflict(k).String()
		}
	}
	for key, g := range groups {
		slices.Sort(g.MACs)
		g.MACs = slices.Compact(g.MACs)
		g.Anomalies = x.anomalies(g.Result, "")
		if byIP {
			k := scopedIP{key.addressDomain(), addr.Unmap()}
			if msg := messages[k]; msg != "" {
				g.Anomalies = append(g.Anomalies, msg)
				g.SharedIPConflict = k.segment.vrf != ""
			}
		}
		g.Status = x.classify(g.Result, byIP)
		out.Groups = append(out.Groups, *g)
	}
	slices.SortFunc(out.Groups, func(a, b Group) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.VRF, b.VRF),
			cmp.Compare(a.VNI, b.VNI), cmp.Compare(a.VLAN, b.VLAN))
	})
	return out
}

func (x *Index) bindingCoverage(scope Scope, byIP bool, unresolved map[regionSwitch]bool) []RegionCoverage {
	regions := map[string]*RegionCoverage{}
	for key, c := range x.coverage {
		if scope.Region != "" && key.region != scope.Region {
			continue
		}
		r := regions[key.region]
		if r == nil {
			r = &RegionCoverage{Region: key.region}
			regions[key.region] = r
		}
		r.Total++
		if !unresolved[key] && c.Status(device.DimMACIPs).Complete() && (byIP || c.Status(device.DimMACs).Complete() && c.Status(device.DimL2Routes).Complete()) {
			r.Complete++
		} else {
			r.Missing = append(r.Missing, key.name)
		}
	}
	out := make([]RegionCoverage, 0, len(regions))
	for _, name := range slices.Sorted(maps.Keys(regions)) {
		r := regions[name]
		slices.Sort(r.Missing)
		out = append(out, *r)
	}
	return out
}
