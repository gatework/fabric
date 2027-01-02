package app

import (
	"context"
	"database/sql"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"
)

// A projection freezes both the catalog version and the kind of subject
// addressed by each rule. Regional rules require more than one member's
// receipt. They are not interchangeable with switch assessments.
type archivedRule struct {
	meta    assess.Meta
	kind    string
	version string
}

var ruleCatalog = buildRuleCatalog()

func buildRuleCatalog() map[string]archivedRule {
	kinds := map[assess.RuleID]string{
		check.RuleSwitchScale: "capacity",
		check.RuleEvidence:    "dimension", check.RuleBGPNoPrefixes: "bgp_peer", check.RuleBGPSessionDown: "bgp_peer",
		check.RuleOSPFNotFull: "ospf_adjacency", check.RuleNVEPeerDown: "nve_peer", check.RuleNVEVNIDown: "vni",
		check.RuleVNINotOperational: "vni", check.RulePortChannelDown: "port_channel_member",
		check.RuleDuplicateMAC: "evpn_route", check.RuleVPCUnhealthy: "vpc_domain",
		check.RuleVPCMemberUnhealthy: "vpc_member", check.RuleVPCMemberDegraded: "vpc_member",
	}
	entries := make(map[string]archivedRule)
	for _, rule := range check.SwitchRules() {
		m := rule.Meta()
		kind := kinds[m.ID]
		if kind == "" {
			kind = "switch"
		}
		entries[string(m.ID)] = archivedRule{m, kind, rules}
	}
	for _, rule := range check.FabricRules() {
		m := rule.Meta()
		entries[string(m.ID)] = archivedRule{m, "region", rules}
	}
	entries["segment_mapping_conflict"] = archivedRule{assess.Meta{ID: "segment_mapping_conflict", Title: "VLAN 与运行中的 VNI 绑定冲突", Severity: assess.SeverityCritical, Requires: []evidence.Dimension{device.DimConfig, device.DimNVEVNIs}}, "vlan", rules}
	return entries
}

// RuleTitle resolves a rule for human reports, retaining unknown historical IDs.
func RuleTitle(id string) string {
	if title := ruleCatalog[id].meta.Title; title != "" {
		return title
	}
	return id
}

func validRule(rule string) bool {
	_, ok := ruleCatalog[rule]
	return rule == "" || ok
}

func ruleDimensions(rule string) []string {
	var dims []string
	for _, d := range ruleCatalog[rule].meta.Requires {
		dims = append(dims, string(d))
		if d == device.DimCDP {
			dims = append(dims, "lldp")
		}
	}
	return dims
}

// Member rules prior to v5 recorded only the runtime table. Retain their
// source references when reading a frozen evaluation after a policy upgrade.
func runtimeOnlyMember(rule, policy string) bool {
	return policy == digestV4 &&
		(rule == string(check.RuleVPCMemberUnhealthy) || rule == string(check.RuleVPCMemberDegraded))
}

// extraEvidence adds the configuration supporting a runtime observation.
func extraEvidence(rule, policy string) evidence.Dimension {
	if runtimeOnlyMember(rule, policy) {
		return ""
	}
	dims := ruleCatalog[rule].meta.Requires
	if len(dims) == 2 && slices.Contains(dims, device.DimConfig) {
		return device.DimConfig
	}
	return ""
}

// ruleCoverage distinguishes a filtered pass from an unrecorded judgment.
// Never evaluate an incomplete region as if one leaf proved all its peers.
func (r *reader) ruleCoverage(ctx context.Context, db *sql.DB) error {
	if r.q.Rule == "" || len(r.page.Findings) > 0 || r.q.Cursor != "" {
		return nil
	}
	rule := ruleCatalog[r.q.Rule]
	if rule.kind == "region" {
		r.gap(Gap{Code: "regional_evidence_required", Subject: r.q.Subject, Reason: regionRequirement(rule.meta.ID)})
		return nil
	}
	filter, args := r.scopeFilter([]any{r.page.Evaluation, r.q.Rule, r.selection()})
	var evaluated bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fabric_evaluations f JOIN fabric_objects o USING(collection_id,subject)
   WHERE f.evaluation_id=? AND f.rule=? AND (? IS NULL OR o.device_key IN (SELECT value FROM json_each(?3)))`+filter+")", args...).Scan(&evaluated)
	if err != nil {
		return err
	}
	if !evaluated {
		code := "rule_not_archived"
		if r.page.GapCount > 0 {
			code = "rule_evidence_missing"
		}
		r.gap(Gap{Code: code, Subject: r.q.Subject, Reason: "no_archived_" + rule.kind + "_judgment"})
	}
	return nil
}

func regionRequirement(id assess.RuleID) string {
	switch id {
	case check.RuleIntentDrift, check.RulePoolUtilization, check.RuleLinkMissing, check.RuleLinkMiscabled, check.RuleLinkUndeclared:
		return "pinned_intent_required"
	case check.RuleBaselineDrift:
		return "pinned_baseline_required"
	case check.RuleRegression:
		return "previous_collection_required"
	default:
		return "complete_region_required"
	}
}

// RuleDescriptor describes evidence and subject scope without exposing any
// inventory data. Requirement explains why a regional rule is not available
// from the frozen per-device projection.
type RuleDescriptor struct {
	ID          string             `json:"id"`
	Title       string             `json:"title"`
	SubjectKind string             `json:"subject_kind"`
	Dimensions  []string           `json:"dimensions"`
	Severity    string             `json:"severity"`
	Version     string             `json:"version"`
	Requirement string             `json:"requirement"`
	Resources   []CapacityResource `json:"resources,omitempty"`
}

// CapacityResource binds the threshold and evidence needed by one scale
// outcome. No fixed limit is exposed for ports counted from configuration.
type CapacityResource struct {
	Name             string   `json:"name"`
	Dimensions       []string `json:"dimensions"`
	Limit            int      `json:"limit,omitempty"`
	ThresholdPercent int      `json:"threshold_percent"`
}

func scaleResources() []CapacityResource {
	d := capacity.DefaultLimits()
	resources := []CapacityResource{
		{Name: "vlans", Limit: d.VLANs},
		{Name: "port_channels", Limit: d.PortChannels},
		{Name: "ports"},
		{Name: "macs", Limit: d.MACs},
		{Name: "nve_peers", Limit: d.NVEPeers},
	}
	for i := range resources {
		r := &resources[i]
		r.ThresholdPercent = check.DefaultCapacityPercent
		r.Dimensions = scaleDimensions(r.Name)
	}
	return resources
}

// ArchivedRules returns a deterministic, independent catalog for discovery.
func ArchivedRules() []RuleDescriptor {
	out := make([]RuleDescriptor, 0, len(ruleCatalog))
	for _, id := range slices.Sorted(maps.Keys(ruleCatalog)) {
		rule := ruleCatalog[id]
		requirement := "pinned_observations"
		if rule.kind == "region" {
			requirement = regionRequirement(rule.meta.ID)
		}
		dims := ruleDimensions(id)
		if rule.meta.ID == check.RuleEvidence {
			for _, d := range append(device.Dimensions(), device.DimLLDP) {
				dims = append(dims, string(d))
			}
		}
		descriptor := RuleDescriptor{ID: id, Title: rule.meta.Title, SubjectKind: rule.kind, Dimensions: dims, Severity: rule.meta.Severity.String(), Version: rule.version, Requirement: requirement}
		if rule.meta.ID == check.RuleSwitchScale {
			descriptor.Resources = scaleResources()
		}
		out = append(out, descriptor)
	}
	return out
}

// A resource verdict depends on fewer dimensions than the entire switch.
// Compare may have just one side for an object, so match its caller-scoped
// identifier independently against each authorized batch.
func (r *reader) resourceDimensions(ctx context.Context, db *sql.DB) ([]string, error) {
	q := r.q
	if q.Subject == "" || len(r.keys) != 1 || q.Subject == r.deviceID(r.keys[0]) {
		return nil, nil
	}
	if r.action != "capacity.inspect" && !strings.HasPrefix(r.action, "risk.") && r.action != "diagnose" {
		return nil, nil
	}
	if q.Rule != "" && q.Rule != string(check.RuleSwitchScale) {
		return nil, nil
	}
	key := r.keys[0]
	rows, err := db.QueryContext(ctx, `SELECT subject,detail FROM fabric_objects
 WHERE collection_id=? AND device_key=? AND kind='capacity'`, q.Collection, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var subject, name string
		if err := rows.Scan(&subject, &name); err != nil {
			return nil, err
		}
		if q.Subject == r.objectID(key, subject) {
			return scaleDimensions(name), nil
		}
	}
	return nil, rows.Err()
}

func scaleDimensions(name string) []string {
	dims := []string{string(device.DimConfig)}
	for _, d := range capacityDimensions(ObjectRef{Kind: "capacity", Name: name}) {
		dims = append(dims, string(d))
	}
	return dims
}
