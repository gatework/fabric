package app

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

var errReviewGap = errors.New("fabric: incomplete review evidence")

// ReviewSummary contains safe conclusions, never source configuration or command text.
type ReviewSummary struct {
	Source        string       `json:"source"`
	Verdict       string       `json:"verdict"`
	SampledCode   string       `json:"sampled_verdict_code,omitempty"`
	CurrentCode   string       `json:"current_verdict_code,omitempty"`
	Mode          string       `json:"mode,omitempty"`
	Steps         []ReviewStep `json:"steps,omitempty"`
	EvidenceCount int          `json:"evidence_count"`
	Total         int          `json:"total"`
}

// ReviewStep is a scoped diagnostic result, with stable codes instead of free text.
type ReviewStep struct {
	Item    string `json:"item"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Subject string `json:"subject_id,omitempty"`
	Count   int    `json:"count,omitempty"`
}

// reviewPinned reads only the selected historical generation. Never load the
// current configuration files in response to a replay request.
func (r *reader) reviewPinned(ctx context.Context, db *sql.DB) error {
	r.runtimeWindow = fleet.RuntimeWindow{}
	docs, err := r.references(ctx, db)
	if err != nil {
		return err
	}
	// These are on-demand reviews, not the archived per-switch evaluation.
	r.page.Evaluation = ""
	if r.action == "reference.list" {
		if len(r.page.References) == 0 {
			r.gap(Gap{Code: "reference_unavailable"})
		}
		return nil
	}
	summary := &ReviewSummary{Source: r.action, Verdict: "unknown"}
	r.page.Review = summary
	for _, ref := range r.page.References {
		r.digest += "/" + ref.Digest
	}
	pos, err := r.position()
	if err != nil {
		return err
	}
	var steps []ReviewStep
	switch r.action {
	case "baseline.evaluate", "baseline.explain", "intent.drift":
		steps, err = r.reviewDevice(ctx, db, docs)
	default:
		steps, err = r.reviewRegion(ctx, db, docs)
	}
	if errors.Is(err, errReviewGap) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.page.GapCount != 0 && (summary.Verdict == "ready" || summary.Verdict == "pass" || summary.Verdict == "ok") {
		summary.Verdict = "unknown"
	}
	summary.Total = len(steps)
	if pos > int64(len(steps)) {
		return op.ErrArguments
	}
	end := min(int(pos)+r.limit, len(steps))
	summary.Steps = steps[pos:end]
	if end < len(steps) {
		r.page.NextCursor = r.cursor(int64(end))
	}
	return nil
}

// Decode only the inputs needed by this operation. The original member still
// owns every command and index, including duplicates, for receipt verification.
func (r *reader) reviewInputs(ctx context.Context, m environment.VerifiedMember, decoder *nxos.RosterDecoder) (*device.Switch, []evidence.Dimension) {
	dims := []evidence.Dimension{device.DimConfig}
	switch r.action {
	case "endpoint.lookup":
		dims = LocateDimensions()
	case "maintenance.assess":
		dims = MaintenanceDimensions()
	case "peers.inspect", "patrol":
		dims = assure.SelectedPeerDimensions(r.q.Layer, r.q.Protocol)
	case "gateway.inspect":
		dims = assure.GatewayDimensions()
		if r.learning {
			for _, d := range LocateDimensions() {
				if !slices.Contains(dims, d) {
					dims = append(dims, d)
				}
			}
		}
	default:
		switch {
		case r.action == "region.evaluate" && r.q.Rule != "":
			for _, d := range ruleCatalog[r.q.Rule].meta.Requires {
				if d != device.DimConfig {
					dims = append(dims, d)
				}
			}
		case !strings.HasPrefix(r.action, "baseline.") && r.action != "intent.drift":
			return rebuildSwitch(ctx, m), append(device.Dimensions(), device.DimLLDP)
		}
	}
	if r.action == "region.evaluate" && slices.Contains(dims, device.DimCDP) && !slices.Contains(dims, device.DimLLDP) {
		dims = append(dims, device.DimLLDP)
	}
	original := m.Capture.Outputs
	m.Capture.Outputs = make([]capture.Output, 0, min(len(original), len(dims)))
	for _, o := range original {
		if dim, ok := nxos.Dimension(o.Command); ok && slices.Contains(dims, dim) {
			m.Capture.Outputs = append(m.Capture.Outputs, o)
		}
	}
	return decoder.Assemble(ctx, switchIdentity(m), nxos.Outputs(ctx, m.Capture)), dims
}

func (r *reader) reviewedSwitch(ctx context.Context, db *sql.DB, key string) (*device.Switch, error) {
	ref := environment.CollectionRef{Environment: r.q.Environment, Module: "fabric", ID: r.q.Collection}
	m, err := environment.PinnedMemberInView(ctx, db, ref, key)
	if err != nil {
		return nil, err
	}
	return r.verifiedSwitch(ctx, m, key, nil)
}

func (r *reader) verifiedSwitch(ctx context.Context, m environment.VerifiedMember, key string, decoder *nxos.RosterDecoder) (*device.Switch, error) {
	if allow := op.DeviceAuthorization(ctx); allow != nil && !allow("fabric", m.Device.Clone()) {
		return nil, op.ErrDenied
	}
	sw, dims := r.reviewInputs(ctx, m, decoder)
	if slices.Contains(dims, device.DimLLDP) && slices.Contains(dims, device.DimCDP) {
		discard := r.unusedNeighbor(sw, &m)
		if discard != "" {
			dims = slices.DeleteFunc(dims, func(d evidence.Dimension) bool { return d == discard })
			clearUnverified(sw, discard)
			sw.Coverage = sw.Coverage.With(discard, evidence.StatusPartial)
		}
	}
	if err := r.checkTaskEvidence(sw, m, dims, key); err != nil {
		return nil, err
	}
	if len(sw.Discovery().Conflicts) > 0 {
		r.gap(Gap{Code: "neighbor_conflict", Subject: r.deviceID(key)})
	}
	identified := sw.Config.MatchesIdentity(m.Device.Name, m.Device.Mgmt) && sw.Role.Valid()
	if isFleetTask(r.action) || r.action == "patrol" {
		identified = sw.Config.MatchesCollectionIdentity(m.Device.Name, m.Device.Mgmt)
	}
	if !sw.Configured() || !identified || sw.Region == "" {
		r.gap(Gap{Code: "configuration_unverified", Dimension: "configuration", Subject: r.deviceID(key)})
		return nil, errReviewGap
	}
	return sw, ctx.Err()
}

func (r *reader) reviewDevice(ctx context.Context, db *sql.DB, docs documents) ([]ReviewStep, error) {
	key, err := r.deviceKey(r.q.Subject)
	if err != nil {
		return nil, err
	}
	sw, err := r.reviewedSwitch(ctx, db, key)
	if err != nil || sw == nil {
		return nil, err
	}
	var steps []ReviewStep
	region, declared := reviewedIdentity(docs.intent, sw)
	if docs.intent != nil && declared == nil {
		r.gap(Gap{Code: "intent_identity_conflict"})
		return nil, nil
	}
	if r.action == "intent.drift" {
		if declared == nil {
			r.gap(Gap{Code: "pinned_intent_required"})
			return nil, nil
		}
		desired := plan.Compile(region, declared)
		changes := plan.Diff(desired, sw.Config, plan.Options{})
		if len(changes) == 0 && desired.ValidateTarget(sw.Config) != nil {
			r.gap(Gap{Code: "intent_prerequisite_unverified"})
			return nil, errReviewGap
		}
		for _, change := range changes {
			steps = append(steps, ReviewStep{Item: string(change.Ref().Kind), Status: "fail", Reason: change.Action().String(), Subject: r.q.Subject})
		}
	} else {
		if docs.baseline == nil {
			r.gap(Gap{Code: "pinned_baseline_required"})
			return nil, nil
		}
		x := docs.baseline.Resolve(sw.Region, sw.Role)
		steps = r.baselineSteps(sw, x)
		if len(steps) == 0 {
			r.gap(Gap{Code: "baseline_item_not_applicable"})
			return nil, nil
		}
	}
	r.page.Review.Verdict = "pass"
	for _, item := range steps {
		if item.Status == "fail" {
			r.page.Review.Verdict = "fail"
			break
		}
	}
	return steps, nil
}

func reviewedIdentity(intent *fabric.Intent, sw *device.Switch) (*fabric.Region, *fabric.Switch) {
	if intent != nil {
		if region, ok := intent.Region(sw.Region); ok {
			for _, d := range region.Switches {
				if matchesSwitch(sw, d) {
					return region, d
				}
			}
		}
	}
	return nil, nil
}

func baselineItems(sw *device.Switch, x baseline.Expectation) map[string]int {
	// Group server addresses by family. Values, paths containing addresses,
	// and arbitrary configuration fragments never enter the result.
	items := map[string]int{}
	for _, list := range [][]string{x.Features, x.ForbiddenFeatures} {
		for _, f := range list {
			items["feature."+f] = 0
		}
	}
	for k := range x.Settings {
		if sw.Config.Applicable(k) {
			items[string(k)] = 0
		}
	}
	exclusive := x.ExclusiveServers != nil && *x.ExclusiveServers
	if len(x.NTPServers) > 0 || exclusive {
		items["ntp_server"] = 0
	}
	if len(x.LogServers) > 0 || exclusive {
		items["logging_server"] = 0
	}
	return items
}

// Public names are documented NX-OS features only. Arbitrary strings in
// a local profile remain addressable through caller-scoped, opaque handles.
func (r *reader) featureItem(name string) string {
	switch strings.TrimPrefix(name, "feature.") {
	case "bgp", "ospf", "ospfv3", "isis", "lldp", "lacp", "vpc", "interface-vlan", "vn-segment-vlan-based", "nv overlay", "nv overlay evpn", "pim", "pim6", "bfd", "dhcp", "tacacs+", "ssh", "nxapi", "telemetry", "vrrp", "hsrp", "udld", "evpn", "sflow", "netflow", "scheduler", "fabric forwarding":
		return name
	}
	return "feature." + r.token("feature", name)
}

func (r *reader) baselineSteps(sw *device.Switch, x baseline.Expectation) []ReviewStep {
	items := baselineItems(sw, x)
	reasons := make(map[string]string)
	for _, d := range baseline.Check(assess.NewSubject("switch", sw.Name), x, sw.Config) {
		attr := d.Path
		if strings.HasPrefix(attr, "ntp_server.") || strings.HasPrefix(attr, "logging_server.") {
			attr, _, _ = strings.Cut(attr, ".")
		}
		items[attr]++
		reason := string(d.Kind)
		if prev := reasons[attr]; prev != "" && prev != reason {
			reason = "multiple_deviations"
		}
		reasons[attr] = reason
	}
	var steps []ReviewStep
	for attr, n := range items {
		reason := reasons[attr]
		if strings.HasPrefix(attr, "feature.") {
			attr = r.featureItem(attr)
		}
		if r.q.Attribute != "" && r.q.Attribute != attr {
			continue
		}
		step := ReviewStep{Item: attr, Status: "pass", Subject: r.q.Subject}
		if n != 0 {
			step.Status = "fail"
			step.Reason = reason
			step.Count = n
		}
		steps = append(steps, step)
	}
	slices.SortFunc(steps, func(a, b ReviewStep) int { return strings.Compare(a.Item, b.Item) })
	return steps
}

func matchesSwitch(sw *device.Switch, declared *fabric.Switch) bool {
	return declared != nil && declared.Mgmt.Addr == sw.Mgmt && declared.Role == sw.Role && declared.MatchesHostname(sw.Name)
}

func (r *reader) regionalAssessment(ctx context.Context, region *fabric.Region, switches []*device.Switch, b *baseline.Profile, previous map[string]*device.Switch) ([]ReviewStep, error) {
	var policy assess.Policy
	if r.q.Rule != "" {
		enabled := true
		policy.OnlyEnabled = true
		policy.Rules = map[assess.RuleID]assess.RulePolicy{assess.RuleID(r.q.Rule): {Enabled: &enabled}}
	}
	engine, err := check.NewAssessor(policy, nil)
	if err != nil {
		return nil, err
	}
	out, err := engine.Fabric(ctx, &check.Fabric{Name: region.Name, Intent: region, Switches: switches, Baseline: b, Previous: previous})
	if err != nil {
		return nil, err
	}
	var steps []ReviewStep
	summary := r.page.Review
	summary.Verdict = "pass"
	for _, row := range out.Rules {
		if r.q.Rule != "" && string(row.Rule) != r.q.Rule {
			continue
		}
		step := ReviewStep{Item: string(row.Rule), Status: "pass", Count: row.Findings}
		switch {
		case row.Rule == check.RuleRegression && previous == nil:
			step.Reason = "previous_collection_required"
		case row.Rule == check.RuleBaselineDrift && b == nil:
			step.Reason = "pinned_baseline_required"
		case row.State != assess.RuleRan:
			step.Reason = "rule_evidence_missing"
		case row.Findings > 0:
			step.Status = "fail"
			summary.Verdict = "fail"
		case row.Rule == check.RuleBaselineDrift && !slices.ContainsFunc(switches, func(sw *device.Switch) bool { return len(baselineItems(sw, b.Resolve(region.Name, sw.Role))) > 0 }):
			step.Reason = "baseline_item_not_applicable"
		case row.Rule == check.RuleIntentDrift && !verifiedIntentTargets(region, switches):
			step.Reason = "intent_prerequisite_unverified"
		case r.runtimeWindow.Skewed() && runtimeRule(string(row.Rule)):
			step.Reason = "runtime_clock_skew"
		}
		if step.Reason != "" {
			step.Status = "unknown"
			r.gap(Gap{Code: step.Reason, Reason: step.Item})
		}
		steps = append(steps, step)
	}
	if len(steps) == 0 {
		r.gap(Gap{Code: "rule_not_archived"})
	}
	return steps, nil
}

func (r *reader) reviewRegion(ctx context.Context, db *sql.DB, docs documents) ([]ReviewStep, error) {
	if docs.intent == nil {
		r.gap(Gap{Code: "pinned_intent_required"})
		return nil, nil
	}
	name := r.q.Region
	var src, dst objectRow
	var err error
	switch r.action {
	case "maintenance.assess":
		key, e := r.deviceKey(r.q.Subject)
		if e != nil {
			return nil, e
		}
		if err = db.QueryRowContext(ctx, "SELECT region FROM fabric_objects WHERE collection_id=? AND device_key=? AND kind='switch'", r.q.Collection, key).Scan(&name); err != nil {
			return nil, environment.ErrReplayUnavailable
		}
	case "path.trace":
		src, err = r.endpointObject(ctx, db, r.q.Source)
		if err != nil {
			return nil, err
		}
		dst, err = r.endpointObject(ctx, db, r.q.Target)
		if err != nil {
			return nil, err
		}
		name = src.scope.Region
		if name == "" || name != dst.scope.Region {
			r.gap(Gap{Code: "cross_region_path_unverified"})
			return nil, nil
		}
	}
	region, ok := docs.intent.Region(name)
	if !ok {
		r.gap(Gap{Code: "region_unverified"})
		return nil, nil
	}
	switches, keys, err := r.loadRegion(ctx, db, region)
	if err != nil || len(switches) == 0 {
		return nil, err
	}
	if r.action == "region.evaluate" {
		var previous map[string]*device.Switch
		if r.q.Previous != "" {
			previous, err = r.previousRegion(ctx, db, region, keys)
			if err != nil && !errors.Is(err, errReviewGap) {
				return nil, err
			}
		}
		return r.regionalAssessment(ctx, region, switches, docs.baseline, previous)
	}
	if r.runtimeWindow.Skewed() {
		r.gap(Gap{Code: "runtime_clock_skew"})
	}
	f := &fleet.Fleet{Intent: &fabric.Intent{Schema: fabric.IntentSchema, Regions: []*fabric.Region{region}}, Switches: switches}
	if r.action == "path.trace" {
		return r.trace(f, src, dst)
	}
	return r.maintenanceImpact(f, keys)
}

func (r *reader) maintenanceImpact(f *fleet.Fleet, keys []string) ([]ReviewStep, error) {
	for i, key := range keys {
		if r.deviceID(key) == r.q.Subject {
			report, err := assure.Maintenance(f, f.Switches[i].Name)
			if err != nil {
				return nil, environment.ErrReplayUnavailable
			}
			r.recordImpact(report)
			return r.maintenanceSteps(report), nil
		}
	}
	return nil, environment.ErrReplayUnavailable
}

func (r *reader) maintenanceSteps(report maintenance.Report) []ReviewStep {
	verdict := maintenanceVerdict(report.Verdict, r.page.GapCount != 0).Code()
	r.page.Review.Verdict = verdict
	r.page.Review.SampledCode = report.Verdict.Code()
	r.page.Review.CurrentCode = verdict
	return []ReviewStep{
		{Item: "single_homed", Count: len(report.SingleHomed), Status: "observed"},
		{Item: "dual_homed", Count: len(report.DualHomed), Status: "observed"},
		{Item: "takeover", Count: len(report.Takeover), Status: verdict},
		{Item: "isolated", Count: len(report.Isolated), Status: "observed"},
		{Item: "degraded", Count: len(report.Degraded), Status: "observed"},
		{Item: "peer_issues", Count: len(report.PeerIssues), Status: "observed"},
	}
}

func verifiedIntentTargets(region *fabric.Region, switches []*device.Switch) bool {
	byName := make(map[string]*fabric.Switch, len(region.Switches))
	for _, d := range region.Switches {
		byName[d.Name] = d
	}
	for _, sw := range switches {
		d := byName[sw.Name]
		if d == nil || plan.Compile(region, d).ValidateTarget(sw.Config) != nil {
			return false
		}
	}
	return true
}

func runtimeRule(id string) bool {
	return slices.ContainsFunc(ruleCatalog[id].meta.Requires, func(dim evidence.Dimension) bool { return dim != device.DimConfig })
}

// Verify each optional table independently. A fresh table wins over a stale
// one. Keep both fresh tables to detect conflicting advertisements.
func (r *reader) unusedNeighbor(sw *device.Switch, m *environment.VerifiedMember) evidence.Dimension {
	l, lp := commandProofForRead(&m.Member, sw, m.Proofs, device.DimLLDP, true)
	c, cp := commandProofForRead(&m.Member, sw, m.Proofs, device.DimCDP, true)
	fresh := func(p proof) bool {
		return p.quality == "complete" && !p.at.After(r.now) && r.now.Sub(p.at) <= riskMaxAge
	}
	switch {
	case fresh(l) && fresh(c):
		return ""
	case fresh(l):
		return device.DimCDP
	case fresh(c):
		return device.DimLLDP
	case l.quality == "complete", c.quality != "complete" && lp >= 0 && cp < 0:
		return device.DimCDP
	default:
		return device.DimLLDP
	}
}

func (r *reader) checkTaskEvidence(sw *device.Switch, m environment.VerifiedMember, dims []evidence.Dimension, key string) error {
	for _, dim := range dims {
		p, pos := commandProofForRead(&m.Member, sw, m.Proofs, dim, r.action != "maintenance.assess")
		if p.quality != "complete" {
			if p.reason == "dimension_missing" && sw.Configured() && nxos.Absent(sw.Config, dim) {
				continue
			}
			sw.Coverage = sw.Coverage.With(dim, evidence.StatusPartial)
			if err := r.discardIncomplete(sw, dim, key, pos, p); err != nil {
				return err
			}
			continue
		}
		if dim != device.DimConfig {
			r.runtimeWindow.Add(p.at)
		}
		r.page.Review.EvidenceCount++
		if r.taskProofs != nil {
			r.addTaskProof(taskProof{key, dim, pos, p}, len(dims))
		} else if len(r.page.Evidence) < 32 {
			r.attach(key, environment.ObservationID(r.q.Collection, key, pos), EvidenceRef{Dimension: string(dim), Quality: p.quality, Identity: p.identity, ObservedAt: p.at.Format(time.RFC3339Nano)})
		}
		if r.action == "maintenance.assess" && maintenanceStale(p.at, r.now) {
			r.gap(Gap{Code: "maintenance_evidence_stale", Dimension: string(dim), Subject: r.deviceID(key)})
		}
	}

	return nil
}

func (r *reader) discardIncomplete(sw *device.Switch, dim evidence.Dimension, key string, pos int, p proof) error {
	if isFleetTask(r.action) || r.action == "patrol" {
		// Optional endpoint tables must not invalidate an independent SVI.
		if !r.learning || slices.Contains(assure.GatewayDimensions(), dim) {
			r.gap(Gap{Code: p.reason, Dimension: string(dim), Subject: r.deviceID(key)})
		}
		clearUnverified(sw, dim)
	}
	if dim != device.DimConfig && (r.action == "path.trace" || r.action == "maintenance.assess") {
		r.gap(Gap{Code: p.reason, Dimension: string(dim), Subject: r.deviceID(key)})
		// Partially decoded rows cannot participate in a forwarding or takeover verdict.
		if pos >= 0 || p.reason == "ambiguous_observation" {
			return errReviewGap
		}
	}
	return nil
}

func (r *reader) addTaskProof(p taskProof, dimensions int) {
	id := r.deviceID(p.key)
	proofs := r.taskProofs[id]
	if proofs == nil {
		proofs = make([]taskProof, 0, dimensions)
	}
	r.taskProofs[id] = append(proofs, p)
}
