package operator

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/maintenance"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/cli/cachecmd"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Linked diagnostic tools accept offline evidence only. An explicit refresh
// remains a separate operation with its own permission.
func inspection(path string) bool {
	switch path {
	case "status", "check", "capacity", "impact", "locate", "path":
		return true
	}
	return false
}

type inspectionInput struct {
	Snapshot, Previous, Region, Switch, Severity string
	Source, Destination, Target, VRF, VLAN, VNI  string
	Select, Exclude                              []string
	Bits                                         int    `json:"subnet-bits"`
	FailOn                                       string `json:"fail-on"`
	SrcRegion                                    string `json:"src-region"`
	DstRegion                                    string `json:"dst-region"`
	SrcVRF                                       string `json:"src-vrf"`
	DstVRF                                       string `json:"dst-vrf"`
	VLANs                                        int    `json:"max-vlans"`
	MACs                                         int    `json:"max-macs"`
	NVEPeers                                     int    `json:"max-nve-peers"`
	PortChannels                                 int    `json:"max-port-channels"`
}

func resultSchema(id string) string { return fmt.Sprintf("%s.v%d", id, resultVersion(id)) }

func (c *invocation) inspect(id string) (map[string]any, error) {
	limits := capacity.DefaultLimits()
	in := inspectionInput{Bits: 24, VLANs: limits.VLANs, MACs: limits.MACs, NVEPeers: limits.NVEPeers, PortChannels: limits.PortChannels}
	raw, err := json.Marshal(c.input)
	if err != nil || json.Unmarshal(raw, &in) != nil || in.Bits < 0 || in.Bits > 32 {
		return invalid(id), c.ctx.Err()
	}
	sel, err := nd.ParseSelection(in.Select, in.Exclude)
	if err != nil {
		return invalid(id), c.ctx.Err()
	}
	settings, err := bootstrap.LoadOperatorSettings(c.ctx, c.layout.Environ, c.layout.Home, c.environment)
	if err != nil {
		return queryFailure(id, "invalid_config"), c.ctx.Err()
	}
	intent, err := bootstrap.ReadIntent(c.ctx, cmp.Or(c.staged["intent"], settings.Intent))
	if err != nil {
		return queryFailure(id, "invalid_intent"), c.ctx.Err()
	}
	q := app.ReadRequest{Intent: intent, Mode: cache.ModeOffline, Selector: sel, Bits: in.Bits, Region: in.Region, Switch: in.Switch}
	switch c.task.path {
	case "locate":
		q.Dimensions = app.LocateDimensions()
	case "capacity":
		q.Dimensions = app.CapacityDimensions()
	case "impact":
		if intent == nil {
			return invalid(id), c.ctx.Err()
		}
		q.Dimensions = app.MaintenanceDimensions()
	}
	f, err := c.loadInspection(cmp.Or(in.Snapshot, settings.Snapshot), q)
	if c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}
	if f == nil {
		return queryFailure(id, "evidence_unavailable"), c.ctx.Err()
	}
	partial := f.ReadFailed || err != nil
	result, status, code := c.evaluate(in, q, f, settings)
	if c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}
	if status == "invalid" {
		return invalid(id), c.ctx.Err()
	}
	if partial && status != "failed" {
		status, code = "partial", "evidence_incomplete"
	}
	doc := queryDocument(id, result, status, code)
	if len(f.Freshness) > 0 {
		doc["evidence"] = f.Freshness
	}
	return doc, nil
}

func queryFailure(id, code string) map[string]any { return queryDocument(id, nil, "failed", code) }
func queryDocument(id string, result any, status, code string) map[string]any {
	issues := []any{}
	if code != "" {
		issues = append(issues, map[string]string{"code": code})
	}
	return map[string]any{"schema": resultSchema(id), "status": status, "result": result, "evidence": []any{}, "issues": issues, "next_actions": []any{}}
}

func (c *invocation) loadInspection(id string, q app.ReadRequest) (*fleet.Fleet, error) {
	if id == "" {
		profile, err := c.layout.ReadEnvironment(c.ctx, c.environment, "")
		if err != nil {
			return nil, err
		}
		if profile == nil {
			return nil, errArgument
		}
		return app.ReadEnvironment(c.ctx, c.layout, profile, q)
	}
	set, err := cachecmd.Pinned(c.ctx, c.layout, c.environment, "", id)
	if err != nil {
		return nil, err
	}
	if set.Manifest.Environment != c.environment || len(set.Manifest.Members) == 0 || slices.ContainsFunc(set.Manifest.Members, func(m snapshot.Member) bool { return m.Device.Platform != nxos.Platform }) {
		return nil, errArgument
	}
	path := set.RuntimeDir()
	if set.Manifest.Kind == "configuration" {
		path = set.ConfigDir()
	}
	return fleet.LoadSnapshot(c.ctx, path, q.Intent, fleet.LoadOptions{Set: set, AllowPartial: true, Selector: &q.Selector, Dimensions: q.Dimensions, SubnetBits: q.Bits})
}

func (c *invocation) evaluate(in inspectionInput, q app.ReadRequest, f *fleet.Fleet, cfg bootstrap.Config) (any, string, string) {
	switch c.task.path {
	case "impact":
		r, err := assure.Maintenance(f, in.Target)
		if err != nil {
			return nil, "invalid", ""
		}
		switch r.Verdict {
		case maintenance.VerdictReady:
			return r, "ok", ""
		case maintenance.VerdictUnknown:
			return r, "partial", "evidence_incomplete"
		case maintenance.VerdictRisky, maintenance.VerdictBlocked:
			return r, "findings", "maintenance_risk"
		default:
			return r, "partial", "evidence_incomplete"
		}
	case "capacity":
		if min(in.VLANs, in.MACs, in.NVEPeers, in.PortChannels) < 1 {
			return nil, "invalid", ""
		}
		limits := capacity.Limits{VLANs: in.VLANs, MACs: in.MACs, NVEPeers: in.NVEPeers, PortChannels: in.PortChannels}
		rows := assure.Capacity(f, in.Region, limits)
		if len(rows) == 0 {
			return []capacity.Region{}, "partial", "scope_empty"
		}
		return rows, "ok", ""
	case "locate":
		scope, err := app.LocationScope(in.Target, in.Region, in.VRF, in.VLAN, in.VNI)
		if err != nil {
			return nil, "invalid", ""
		}
		res := assure.Endpoints(f).LookupScoped(in.Target, scope)
		switch res.Status {
		case "ambiguous":
			return res, "partial", "scope_ambiguous"
		case "incomplete":
			return res, "partial", "evidence_incomplete"
		case "conflict", "not_found":
			return res, "findings", res.Status
		default:
			return res, "ok", ""
		}
	case "path":
		return evaluatePath(in, f)
	default:
		return c.assess(in, q, f, cfg)
	}
}

func evaluatePath(in inspectionInput, f *fleet.Fleet) (any, string, string) {
	for _, target := range []string{in.Source, in.Destination} {
		if _, err := netip.ParseAddr(target); err != nil {
			if _, err := fabric.ParseMAC(target); err != nil {
				return nil, "invalid", ""
			}
		}
	}
	trace, err := assure.PathFabric(f).TraceIn(in.Source, in.Destination, endpoint.Scope{Region: in.SrcRegion, VRF: in.SrcVRF}, endpoint.Scope{Region: in.DstRegion, VRF: in.DstVRF})
	if err != nil {
		code, status := "endpoint_incomplete", "partial"
		if errors.Is(err, reach.ErrNotFound) {
			code, status = "endpoint_not_found", "findings"
		}
		if errors.Is(err, reach.ErrAmbiguous) {
			code = "endpoint_ambiguous"
		}
		return map[string]string{"source": in.Source, "destination": in.Destination, "code": code, "detail": code}, status, code
	}
	switch trace.Verdict {
	case topology.VerdictOK:
		return trace, "ok", ""
	case topology.VerdictUnknown:
		return trace, "partial", "evidence_incomplete"
	case topology.VerdictFail:
		return trace, "findings", "path_failed"
	default:
		return trace, "partial", "evidence_incomplete"
	}
}

func (c *invocation) assess(in inspectionInput, q app.ReadRequest, f *fleet.Fleet, cfg bootstrap.Config) (any, string, string) {
	base, err := bootstrap.ReadBaseline(c.ctx, cmp.Or(c.staged["baseline"], cfg.Baseline))
	if err != nil {
		return nil, "failed", "invalid_baseline"
	}
	req := assure.CheckRequest{Fleet: f, Region: in.Region, Baseline: base}
	threshold := assess.SeverityUnset
	if in.FailOn != "" {
		threshold, err = assess.ParseSeverity(in.FailOn)
		if err != nil {
			return nil, "invalid", ""
		}
	}
	if c.task.path == "status" {
		health, findings, err := assure.Status(c.ctx, req)
		if err != nil {
			return nil, "failed", "assessment_failed"
		}
		if health.Incomplete() {
			return health, "partial", "evidence_incomplete"
		}
		if !threshold.Valid() {
			return health, "ok", ""
		}
		return assessmentResult(health, findings, threshold)
	}
	if in.Switch != "" && req.Region == "" {
		sw, err := f.Switch(in.Switch)
		if err != nil {
			return nil, "invalid", ""
		}
		req.Region = sw.Region
	}
	req.Policy, err = bootstrap.ReadPolicy(c.ctx, cmp.Or(c.staged["policy"], cfg.Policy))
	if err != nil {
		return nil, "failed", "invalid_policy"
	}
	if in.Previous != "" {
		req.Previous, err = c.loadInspection(in.Previous, q)
		if err != nil || req.Previous == nil || req.Previous.ReadFailed {
			return nil, "failed", "evidence_incomplete"
		}
	}
	rep, err := assure.Check(c.ctx, req)
	if err != nil {
		return nil, "failed", "assessment_failed"
	}
	rep, err = assure.FilterCheck(rep, f, in.Switch, "")
	if err != nil {
		return nil, "invalid", ""
	}
	view, err := assure.FilterCheck(rep, f, "", in.Severity)
	if err != nil {
		return nil, "invalid", ""
	}
	if !threshold.Valid() {
		return assessmentResult(view, view, assess.SeverityInfo)
	}
	return assessmentResult(view, rep, threshold)
}

func assessmentResult(result any, rep check.Report, threshold assess.Severity) (any, string, string) {
	if rep.Incomplete() {
		return result, "partial", "evidence_incomplete"
	}
	if slices.ContainsFunc(rep.Findings(), func(f assess.Finding) bool { return f.Severity >= threshold }) {
		return result, "findings", "threshold_reached"
	}
	return result, "ok", ""
}
