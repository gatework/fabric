package app

import (
	"context"
	"database/sql"
	"maps"
	"slices"

	"github.com/gatework/fabric/device"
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
		check.RuleEvidence: "dimension", check.RuleBGPNoPrefixes: "bgp_peer", check.RuleBGPSessionDown: "bgp_peer",
		check.RuleOSPFNotFull: "ospf_adjacency", check.RuleNVEPeerDown: "nve_peer", check.RuleNVEVNIDown: "vni",
		check.RuleVNINotOperational: "vni", check.RulePortChannelDown: "port_channel_member",
		check.RuleDuplicateMAC: "evpn_route", check.RuleVPCUnhealthy: "vpc_domain",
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
	entries["fabric.vpc_member_unhealthy"] = archivedRule{assess.Meta{ID: "fabric.vpc_member_unhealthy", Title: "vPC 成员不可用或一致性检查未通过", Severity: assess.SeverityHigh, Requires: []evidence.Dimension{device.DimVPC}}, "vpc_member", rules}
	return entries
}

func validRule(rule string) bool {
	_, ok := ruleCatalog[rule]
	return rule == "" || ok
}

func ruleDimensions(rule string) []string {
	var dims []string
	for _, d := range ruleCatalog[rule].meta.Requires {
		dims = append(dims, string(d))
	}
	return dims
}

// extraEvidence adds the configuration supporting a runtime observation.
func extraEvidence(rule string) evidence.Dimension {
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
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	SubjectKind string   `json:"subject_kind"`
	Dimensions  []string `json:"dimensions"`
	Severity    string   `json:"severity"`
	Version     string   `json:"version"`
	Requirement string   `json:"requirement"`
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
			for _, d := range device.Dimensions() {
				dims = append(dims, string(d))
			}
		}
		out = append(out, RuleDescriptor{ID: id, Title: rule.meta.Title, SubjectKind: rule.kind, Dimensions: dims, Severity: rule.meta.Severity.String(), Version: rule.version, Requirement: requirement})
	}
	return out
}
