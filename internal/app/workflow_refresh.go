package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// WorkflowRefresh is projected for the caller. Only opaque device references
// leave the application. Workflow is absent until the new publication is verified.
type WorkflowRefresh struct {
	Environment string          `json:"environment"`
	Task        string          `json:"task"`
	Source      string          `json:"source_collection_id"`
	ContextRef  string          `json:"context_ref"`
	TargetCount int             `json:"target_count"`
	Targets     []string        `json:"targets"`
	Dimensions  []string        `json:"dimensions"`
	Digest      string          `json:"digest"`
	Collection  string          `json:"collection_id,omitempty"`
	Issue       string          `json:"issue,omitempty"`
	Workflow    *WorkflowResult `json:"workflow,omitempty"`
}

// Status keeps publication failures distinct from the diagnostic verdict.
func (p *WorkflowRefresh) Status() string {
	if p.Issue != "" {
		return "partial"
	}
	if p.Workflow != nil {
		return p.Workflow.Status()
	}
	return "ok"
}

// WorkflowCollector runs a single strict live collection with an exact device
// selection. Its result is never trusted as a substitute for committed evidence.
type WorkflowCollector func(ctx context.Context, selectors, dimensions []string) error

type workflowPlan struct {
	WorkflowRefresh
	request WorkflowRequest
	devices []nd.Device
	keys    []string
}

// RefreshWorkflow previews without a collector. Supplying a digest in preview
// mode validates an existing selection for a host's independent authorization.
func RefreshWorkflow(ctx context.Context, path string, layout nboot.Env, q WorkflowRequest, digest string, collect WorkflowCollector) (WorkflowRefresh, error) {
	if collect != nil && digest == "" {
		return WorkflowRefresh{}, op.ErrArguments
	}
	q, err := ResolveWorkflow(ctx, q)
	if err != nil {
		return WorkflowRefresh{}, err
	}
	if q.Collection == "" || q.Cursor != "" || q.AccessCursor != "" || q.RefreshCursor != "" {
		return WorkflowRefresh{}, op.ErrArguments
	}
	if q.Limit == 0 {
		q.Limit = 20
	}
	action, err := q.operation()
	if err != nil {
		return WorkflowRefresh{}, err
	}
	caller, ok := op.CallerFrom(ctx)
	if !ok || len(caller.Key) != 32 || caller.Environment != q.Environment || caller.Managed && op.DeviceAuthorization(ctx) == nil {
		return WorkflowRefresh{}, op.ErrDenied
	}
	if err = q.authorizeInputs(caller); err != nil {
		return WorkflowRefresh{}, err
	}
	if err = q.BindBoundaries(ctx, layout); err != nil {
		return WorkflowRefresh{}, err
	}
	ctx = environment.WithPrivateEnvironment(ctx, q.Environment)
	p := workflowPlan{request: q}
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		return p.selectTargets(ctx, db, caller, action, path)
	})
	if err != nil {
		if errors.Is(err, environment.ErrReplayUnavailable) || errors.Is(err, errNotIndexed) {
			return WorkflowRefresh{}, op.ErrDenied
		}
		return WorkflowRefresh{}, err
	}
	if digest != "" && digest != p.Digest {
		return WorkflowRefresh{}, op.ErrDenied
	}
	if collect == nil {
		return p.WorkflowRefresh, nil
	}
	return p.run(ctx, path, layout, collect)
}

func (p *workflowPlan) selectTargets(ctx context.Context, db *sql.DB, caller op.Caller, action, path string) error {
	q := p.request
	r := reader{path: path, caller: caller, action: action, page: emptyPage(q.Collection), now: time.Now().UTC(),
		q: InsightRequest{Collection: q.Collection, Environment: q.Environment, Region: q.Region, VRF: q.VRF, VNI: q.VNI, VLAN: q.VLAN}}
	if err := r.selectMembers(ctx, db); err != nil {
		return err
	}
	w := WorkflowResult{Task: q.Task, Scope: WorkflowScope{Region: q.Region}}
	if err := w.resolveInputs(ctx, db, &r, q); err != nil {
		return err
	}
	if w.Choose != "" || w.GapCount > 0 {
		ok, err := w.scopeMissingPath(ctx, db, &r, q)
		if err != nil {
			return err
		}
		if !ok {
			return op.ErrArguments
		}
	}
	if len(r.keys) == 0 || q.membership != "" && q.membership != r.membership() {
		return op.ErrDenied
	}
	if err := w.issueReference(&r, q); err != nil {
		return err
	}
	p.Environment = q.Environment
	p.Task, p.Source, p.ContextRef = q.Task, q.Collection, w.ContextRef
	p.keys, p.TargetCount = r.keys, len(r.keys)
	p.request.membership = r.membership()
	p.request.Region = r.q.Region
	return p.bindTargets(ctx, db, &r, q)
}

func (p *workflowPlan) bindTargets(ctx context.Context, db *sql.DB, r *reader, q WorkflowRequest) error {
	for _, dim := range workflowDimensions(q.Task) {
		p.Dimensions = append(p.Dimensions, string(dim))
	}
	ref := environment.CollectionRef{Module: "fabric", Environment: q.Environment, ID: q.Collection}
	var changes []any
	var lldp, cdp bool
	for _, key := range p.keys {
		if q.boundaries.Reason(key, time.Time{}) == "change_pending" {
			return op.ErrDenied
		}
		m, err := environment.PinnedMemberInView(ctx, db, ref, key)
		if err != nil {
			return err
		}
		if m.Receipt.IdentityConflict() || m.Device.Platform != nxos.Platform || m.Device.Validate() != nil {
			return op.ErrDenied
		}
		if slices.Contains(p.Dimensions, "cdp") {
			sw := rebuildSwitch(ctx, m)
			if sw.Has(device.DimLLDP) || nxos.DiscoveryDimension(sw.Config) == device.DimLLDP {
				lldp = true
			} else {
				cdp = true
			}
		}
		p.devices = append(p.devices, m.Device)
		p.Targets = append(p.Targets, r.deviceID(key))
		changes = append(changes, q.boundaries[key])
	}
	if lldp {
		if cdp {
			p.Dimensions = append(p.Dimensions, "lldp")
		} else {
			p.Dimensions[slices.Index(p.Dimensions, "cdp")] = "lldp"
		}
	}
	if err := p.guard(op.DeviceAuthorization(ctx))(p.devices); err != nil {
		return err
	}
	body, err := json.Marshal([]any{q, r.digest, r.policy, p.devices, p.Dimensions, changes})
	if err != nil {
		return err
	}
	p.Digest = r.token("workflow.refresh", string(body))
	return nil
}

// Check the actual devices after inventory reload, including view, site,
// labels and all fields used by a caller's device policy. Ordering is immaterial.
func (p *workflowPlan) guard(allow func(string, nd.Device) bool) func([]nd.Device) error {
	want := make(map[string]nd.Device, len(p.keys))
	for i, k := range p.keys {
		want[k] = p.devices[i]
	}
	return func(ds []nd.Device) error {
		if len(ds) != len(want) {
			return op.ErrDenied
		}
		seen := make(map[string]bool, len(ds))
		for _, d := range ds {
			k := cache.DeviceKey(d, d.Labels["view"])
			old, ok := want[k]
			if !ok || seen[k] || allow != nil && !allow("fabric", d.Clone()) {
				return op.ErrDenied
			}
			before, e := json.Marshal(old)
			after, f := json.Marshal(d)
			if e != nil || f != nil || !slices.Equal(before, after) {
				return op.ErrDenied
			}
			seen[k] = true
		}
		return nil
	}
}

func (p *workflowPlan) run(ctx context.Context, path string, layout nboot.Env, collect WorkflowCollector) (WorkflowRefresh, error) {
	selectors := make([]string, 0, len(p.devices))
	for _, d := range p.devices {
		selectors = append(selectors, "ip="+d.Mgmt.String())
	}
	guarded := collection.WithTargetGuard(ctx, p.guard(op.DeviceAuthorization(ctx)))
	guarded, committed := evidence.TrackCollection(guarded, "fabric")
	started := time.Now().UTC()
	err := collect(guarded, selectors, slices.Clone(p.Dimensions))
	p.Collection = committed()
	if p.Collection == "" || p.Collection == p.Source {
		if err != nil {
			return WorkflowRefresh{}, err
		}
		p.Collection = ""
		return p.partial("publication_unconfirmed")
	}
	if err != nil {
		return p.partial("collection_incomplete")
	}
	if err = environment.Read(ctx, path, func(db *sql.DB) error { return p.confirm(ctx, db, started) }); err != nil {
		if ctx.Err() != nil {
			return WorkflowRefresh{}, ctx.Err()
		}
		return p.partial("collection_unverified")
	}
	next := p.request
	next.Collection, next.Previous = p.Collection, p.Source
	if err = next.BindBoundaries(ctx, layout); err != nil {
		return WorkflowRefresh{}, err
	}
	w, err := ReadWorkflow(ctx, path, next)
	if err != nil {
		return WorkflowRefresh{}, err
	}
	p.Workflow = &w
	return p.WorkflowRefresh, nil
}

// A partial result retains the original selection and any committed batch ID.
// Returning a transport error here would discard the receipt before delivery.
func (p *workflowPlan) partial(issue string) (WorkflowRefresh, error) {
	p.Issue = issue
	return p.WorkflowRefresh, nil
}

// Verify only the exact child of this submission. A concurrent newer batch
// cannot supply missing devices or replace even one failed observation.
func (p *workflowPlan) confirm(ctx context.Context, db *sql.DB, started time.Time) error {
	ref := environment.CollectionRef{Environment: p.request.Environment, Module: "fabric", ID: p.Collection}
	rows, err := loadInventory(ctx, db, p.Collection, len(p.devices))
	if err != nil {
		return err
	}
	devices := make([]nd.Device, len(rows))
	for i, row := range rows {
		devices[i] = row.device
	}
	if err = p.guard(op.DeviceAuthorization(ctx))(devices); err != nil {
		return err
	}
	for _, k := range p.keys {
		m, err := environment.PinnedMemberInView(ctx, db, ref, k)
		if err != nil {
			return err
		}
		if !CollectionComplete(ctx, m, p.Dimensions) {
			return environment.ErrReplayUnavailable
		}
		for _, proof := range m.Proofs {
			if proof.ObservedAt.Before(started) || proof.Source != cache.SourceCollected {
				return environment.ErrReplayUnavailable
			}
		}
	}
	return nil
}

// Document carries the same follow-up and comparison semantics for local
// commands, linked CLI clients and managed operators.
func (p *WorkflowRefresh) Document(request string, submit, bound bool) map[string]any {
	opID := "fabric.workflow.refresh"
	actions := []NextAction{}
	issues := []Gap{}
	refs := []string{p.Source}
	if !submit {
		opID += ".preview"
		args := obj{"context_ref": p.ContextRef, "digest": p.Digest}
		if !bound {
			args["environment"] = p.Environment
		}
		actions = append(actions, NextAction{Operation: "fabric.workflow.refresh", Arguments: args, Reason: "explicit_collection_required", Permissions: []string{"collect"}})
	}
	if p.Collection != "" {
		refs = append(refs, p.Collection)
	}
	if p.Issue != "" {
		issues = append(issues, Gap{Code: p.Issue})
	}
	if w := p.Workflow; w != nil {
		if bound {
			for _, a := range w.Actions {
				delete(a.Arguments, "environment")
			}
		}
		actions = w.Actions
		issues = w.Gaps
	}
	return term.OperationDocument(opID, request, obj{"schema": opID + ".v1", "generated": time.Now().UTC(), "result": p, "status": p.Status(), "evidence": refs, "issues": issues, "next_actions": actions})
}
