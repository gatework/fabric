package app

import (
	"cmp"
	"net/netip"
	"strings"

	"github.com/gatework/fabric"
	op "github.com/gatework/netops/v2/operator"
)

// Diagnosis summarizes only this page. Gaps and coverage always span the query.
type Diagnosis struct {
	Scenario       string   `json:"scenario"`
	Confirmed      int      `json:"confirmed_on_page"`
	Unconfirmed    int      `json:"unconfirmed_on_page"`
	EvidenceNeeded []string `json:"evidence_needed"`
	More           bool     `json:"more"`
}

func scenarioDimensions(s string) []string {
	switch s {
	case "endpoint":
		return []string{"configuration", "macs", "mac_ips", "l2routes", "port_channels", "vpc", "nve_vnis"}
	case "segment":
		return []string{"configuration", "nve_vnis"}
	case "vpc":
		return []string{"configuration", "interfaces", "port_channels", "vpc", "nve_vnis"}
	case "overlay":
		return []string{"bgp_evpn", "nve_peers", "nve_vnis", "l2routes", "mac_ips", "configuration"}
	case "connectivity":
		return []string{"configuration", "interfaces", "port_channels", "vpc", "macs", "mac_ips", "l2routes", "bgp_evpn", "nve_vnis", "nve_peers", "ospf"}
	case "maintenance":
		return []string{"configuration", "interfaces", "port_channels", "vpc", "macs", "cdp", "lldp", "bgp_evpn", "nve_vnis", "nve_peers", "ospf"}
	default:
		return nil
	}
}

func lookupValue(q InsightRequest) (string, string) {
	switch {
	case q.MAC != "":
		return q.MAC, "mac"
	case q.IP != "":
		return q.IP, "ip"
	default:
		return q.Name, "hostname"
	}
}

func normalizeSelection(action string, q *InsightRequest, c op.Caller) error {
	if q.Rule != "" && !validRule(q.Rule) {
		return op.ErrArguments
	}
	if q.Scenario != "" && (action != "diagnose" || q.Rule != "" || scenarioDimensions(q.Scenario) == nil) {
		return op.ErrArguments
	}
	if len(q.Fields) > 0 {
		if action != "fact.list" || len(q.Fields) > 16 || q.Attribute != "" {
			return op.ErrArguments
		}
		seen := make(map[string]bool, len(q.Fields))
		for _, v := range q.Fields {
			if v == "" || seen[v] || len(v) > 160 {
				return op.ErrArguments
			}
			seen[v] = true
		}
	}
	val, perm := lookupValue(*q)
	if val == "" {
		return nil
	}
	if (action != "object.resolve" && action != "endpoint.lookup" && action != "route.lookup" && action != "route.receipts") || len(val) != len(q.MAC)+len(q.IP)+len(q.Name) || len(val) > 253 || strings.TrimSpace(val) != val {
		return op.ErrArguments
	}
	if !c.Fields[perm] {
		return op.ErrDenied
	}
	switch perm {
	case "mac":
		m, err := fabric.ParseMAC(val)
		if err != nil {
			return op.ErrArguments
		}
		q.MAC = string(m)
	case "ip":
		ip, err := netip.ParseAddr(val)
		if err != nil || ip.Zone() != "" {
			return op.ErrArguments
		}
		if (action == "route.lookup" || action == "route.receipts") && !ip.Is4() {
			return op.ErrArguments
		}
		q.IP = ip.Unmap().String()
	}
	return nil
}

func (r *reader) diagnose() {
	p := &r.page
	d := &Diagnosis{Scenario: cmp.Or(r.q.Scenario, r.q.Rule, "health"), More: p.NextCursor != "", EvidenceNeeded: []string{}}
	seen := map[string]bool{}
	for _, dim := range r.missing {
		seen[dim] = true
		d.EvidenceNeeded = append(d.EvidenceNeeded, dim)
	}
	for _, g := range p.Gaps {
		if g.Dimension != "" && !seen[g.Dimension] {
			seen[g.Dimension] = true
			d.EvidenceNeeded = append(d.EvidenceNeeded, g.Dimension)
		}
	}
	for _, f := range p.Findings {
		if f.Verdict == "fail" {
			d.Confirmed++
		} else {
			d.Unconfirmed++
		}
		if len(f.EvidenceIDs) == 0 || seen[f.EvidenceIDs[0]] || len(p.Actions) >= 12 {
			continue
		}
		id := f.EvidenceIDs[0]
		seen[id] = true
		args := map[string]any{"collection_id": r.q.Collection, "evidence_id": id}
		if !r.caller.Managed {
			args["environment"] = r.q.Environment
		}
		p.Actions = append(p.Actions, NextAction{Operation: "fabric.evidence.explain", Arguments: args, Reason: f.Rule, Permissions: []string{"read"}})
	}
	p.Diagnosis = d
}
