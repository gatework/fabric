package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"time"

	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// WorkflowRequest keeps human inputs distinct from opaque references. A
// reference, a continuation or a comparison must carry its original batch.
type WorkflowRequest struct {
	Recheck       bool `json:"recheck,omitempty"`
	priorWarning  string
	priorHistory  string
	ContextRef    string `json:"context_ref,omitempty"`
	AccessCursor  string `json:"access_cursor,omitempty"`
	membership    string
	deadline      int64
	changeRoot    string
	boundaries    environment.Boundaries // Runtime-only binding, never accepted from the wire.
	RefreshCursor string                 `json:"refresh_cursor,omitempty"`
	Environment   string                 `json:"environment,omitempty"`
	Task          string                 `json:"task"`
	Collection    string                 `json:"collection_id,omitempty"`
	Previous      string                 `json:"previous_collection_id,omitempty"`
	Source        string                 `json:"source,omitempty"`
	Target        string                 `json:"target,omitempty"`
	SourceID      string                 `json:"source_id,omitempty"`
	TargetID      string                 `json:"target_id,omitempty"`
	Region        string                 `json:"region,omitempty"`
	VRF           string                 `json:"vrf,omitempty"`
	VLAN          int                    `json:"vlan,omitempty"`
	VNI           int                    `json:"vni,omitempty"`
	Cursor        string                 `json:"cursor,omitempty"`
	Limit         int                    `json:"limit,omitempty"`
}

// WorkflowResult retains the original evidence page and a whole-query decision.
type WorkflowResult struct {
	TaskPage
	ContextRef       string               `json:"context_ref,omitempty"`
	ContextExpires   string               `json:"context_expires_at,omitempty"`
	AccessTotal      int                  `json:"access_total,omitempty"`
	AccessFirst      int                  `json:"access_first,omitempty"`
	AccessLast       int                  `json:"access_last,omitempty"`
	AccessCursor     string               `json:"next_access_cursor,omitempty"`
	HistoryCandidate string               `json:"historical_collection_id,omitempty"`
	Guidance         string               `json:"guidance,omitempty"`
	Access           []AccessImpact       `json:"access,omitempty"`
	RefreshCursor    string               `json:"next_refresh_cursor,omitempty"`
	Task             string               `json:"task"`
	Summary          string               `json:"summary"`
	Scope            WorkflowScope        `json:"scope"`
	Candidates       []ObjectRef          `json:"candidates"`
	Choose           string               `json:"choose,omitempty"`
	MoreCandidates   bool                 `json:"more_candidates,omitempty"`
	Confirmed        int                  `json:"confirmed"`
	Unknown          int                  `json:"unknown"`
	RefreshTargets   int                  `json:"refresh_targets"`
	Verification     WorkflowVerification `json:"verification"`
}

// WorkflowScope describes the authorized selection, never the hidden roster.
type WorkflowScope struct {
	Fields      []string `json:"fields,omitempty"`
	Environment string   `json:"environment"`
	Selection   string   `json:"selection"`
	Devices     int      `json:"devices"`
	Region      string   `json:"region,omitempty"`
	VRF         string   `json:"vrf,omitempty"`
	VLAN        int      `json:"vlan,omitempty"`
	VNI         int      `json:"vni,omitempty"`
	Source      string   `json:"source_id,omitempty"`
	Target      string   `json:"target_id,omitempty"`
}

// WorkflowVerification deliberately separates observations from application tests.
type WorkflowVerification struct {
	ComparisonReason string `json:"comparison_reason,omitempty"`
	Previous         string `json:"previous_collection_id,omitempty"`
	Comparison       string `json:"comparison"`
	Service          string `json:"service"`
}

// WorkflowInput is shared by the suite registry and the local workflow command.
func WorkflowInput(bound bool) map[string]any {
	schema := InsightInput("object.resolve", bound)
	fields, _ := schema["properties"].(obj)
	for _, k := range []string{"subject_id", "kind", "ip", "mac", "name"} {
		delete(fields, k)
	}
	delete(schema, "not")
	fields["recheck"] = obj{"type": "boolean", "description": "沿用任务引用，只读取最新可见批次与原批次核对，不连接设备"}
	fields["access_cursor"] = fields["cursor"]
	fields["context_ref"] = obj{"type": "string", "minLength": 1, "maxLength": 4096, "pattern": "^[A-Za-z0-9_-]+$"}
	fields["refresh_cursor"] = fields["cursor"]
	fields["task"] = obj{"type": "string", "enum": []string{"status", "locate", "path", "impact", "peers", "gateway"}}
	for _, k := range []string{"source_id", "target_id", "previous_collection_id"} {
		fields[k] = fields["collection_id"]
	}
	for _, k := range []string{"source", "target"} {
		fields[k] = obj{"type": "string", "minLength": 1, "maxLength": 253}
	}
	delete(schema, "required")
	schema["oneOf"] = []any{obj{"required": []string{"task"}}, obj{"required": []string{"context_ref"}}}
	return schema
}

func (q *WorkflowRequest) operation() (string, error) {
	if q.AccessCursor != "" && (q.Task != "impact" || q.Collection == "") {
		return "", op.ErrArguments
	}
	if q.Collection == "" && (q.RefreshCursor != "" || q.Cursor != "" || q.SourceID != "" || q.TargetID != "" || q.Previous != "") || q.Previous != "" && q.Previous == q.Collection ||
		q.Limit < 0 || q.Limit > 100 || q.VLAN < 0 || q.VLAN > 4094 || q.VNI < 0 || q.VNI > 16777214 || q.Environment == "" {
		return "", op.ErrArguments
	}
	if (q.Source != "" && q.SourceID != "") || (q.Target != "" && q.TargetID != "") ||
		(q.Source != "" || q.SourceID != "") != (q.Task == "path") ||
		(q.Target != "" || q.TargetID != "") != (q.Task == "path" || q.Task == "locate" || q.Task == "impact") {
		return "", op.ErrArguments
	}
	if (q.Task == "impact" || q.Task == "peers" || q.Task == "status") && (q.VRF != "" || q.VLAN != 0 || q.VNI != 0) {
		return "", op.ErrArguments
	}
	switch q.Task {
	case "status":
		return "diagnose", nil
	case "locate":
		return "endpoint.lookup", nil
	case "impact":
		return "maintenance.assess", nil
	case "path":
		return "path.trace", nil
	case "peers":
		return "peers.inspect", nil
	case "gateway":
		return "gateway.inspect", nil
	default:
		return "", op.ErrArguments
	}
}

// ReadWorkflow never collects. It resolves both operands and checks the
// evidence inside the same verified, private generation.
func ReadWorkflow(ctx context.Context, path string, q WorkflowRequest) (WorkflowResult, error) {
	recheck := q.Recheck
	q, err := ResolveWorkflow(ctx, q)
	if err != nil {
		return WorkflowResult{}, err
	}
	action, err := q.operation()
	if err != nil {
		return WorkflowResult{}, err
	}
	caller, ok := op.CallerFrom(ctx)
	if !ok || len(caller.Key) != 32 || caller.Environment != q.Environment || caller.Managed && op.DeviceAuthorization(ctx) == nil {
		return WorkflowResult{}, op.ErrDenied
	}
	if err := q.authorizeInputs(caller); err != nil {
		return WorkflowResult{}, err
	}
	ctx = environment.WithPrivateEnvironment(ctx, q.Environment)
	if q.Limit == 0 {
		q.Limit = 20
	}
	scope, coverage, err := q.selectWorkflowScope(ctx, path, recheck)
	if recheck && err == nil && q.Collection == q.Previous {
		pending := WorkflowResult{TaskPage: emptyPage(q.Collection).TaskPage, Task: q.Task, Scope: scope, Candidates: []ObjectRef{}, Verification: WorkflowVerification{Service: "not_verified", Comparison: "incomparable", Previous: q.Previous, ComparisonReason: "no_new_observation"}}
		pending.block("no_new_observation")
		pending.Summary = "尚无更新批次，无法复验"
		pending.Guidance = "请等待新的授权采集结果，或使用原任务引用预览补采范围。"
		return pending, nil
	}
	initial := WorkflowResult{TaskPage: emptyPage(q.Collection).TaskPage, Task: q.Task, Scope: scope, Candidates: []ObjectRef{}, Verification: WorkflowVerification{Service: "not_verified", Comparison: "not_requested", Previous: q.Previous}}
	if q.Previous != "" {
		initial.Verification.Comparison = "incomparable"
	}
	w := initial
	if err == nil {
		err = environment.Read(ctx, path, func(db *sql.DB) error { return w.run(ctx, db, path, action, q, caller) })
	}
	if ctx.Err() != nil {
		return WorkflowResult{}, ctx.Err()
	}
	if err != nil {
		w = initial
		if failure := w.readFailure(err, recheck); failure != nil {
			return WorkflowResult{}, failure
		}
	}
	if err == nil && coverage.reason != "" {
		w.block(coverage.reason)
		w.Gaps[len(w.Gaps)-1].Reason = coverage.history
		w.Verification.Comparison = initial.Verification.Comparison
		if w.Review != nil {
			w.downgradeReview()
		}
	}
	if err == nil && w.Coverage != "complete" {
		w.HistoryCandidate = coverage.history
	}
	w.finish(caller.Managed)
	return w, nil
}

func (q *WorkflowRequest) selectWorkflowScope(ctx context.Context, path string, recheck bool) (WorkflowScope, scopeHistory, error) {
	scope := WorkflowScope{Environment: q.Environment, Selection: "pinned", Region: q.Region, VRF: q.VRF, VLAN: q.VLAN, VNI: q.VNI}
	var coverage scopeHistory
	var err error
	if recheck {
		q.Previous, q.Collection = q.Collection, ""
	}
	if q.Collection == "" || (q.membership == "" && (q.Cursor != "" || q.RefreshCursor != "" || q.AccessCursor != "")) {
		if q.Collection == "" {
			scope.Selection = "latest_authorized"
		}
		q.Collection, coverage, err = q.latestScope(ctx, path)
		if err == nil && q.Collection == "" {
			err = environment.ErrReplayUnavailable
		}
	}

	if !recheck && q.priorWarning != "" && coverage.reason == "" {
		coverage.reason, coverage.history = q.priorWarning, q.priorHistory
	}
	q.priorWarning, q.priorHistory = coverage.reason, coverage.history
	return scope, coverage, err
}

// Status has the same semantics for text, scripts, and AI.
func (w *WorkflowResult) Status() string {
	switch {
	case w.Choose != "":
		return "needs_review"
	case w.Confirmed > 0:
		return "findings"
	case w.Coverage != "complete" || w.Unknown > 0:
		return "partial"
	default:
		return "ok"
	}
}

// Document publishes caller-scoped evidence and only independently authorized next steps.
func (w *WorkflowResult) Document(request string, bound bool) map[string]any {
	if bound {
		for _, a := range w.Actions {
			delete(a.Arguments, "environment")
		}
	}
	refs := make([]string, 0, len(w.Evidence))
	for _, ref := range w.Evidence {
		refs = append(refs, ref.ID)
	}
	return term.OperationDocument("fabric.workflow", request, obj{"schema": "fabric.workflow.v1", "generated": time.Now().UTC(), "result": w, "status": w.Status(), "evidence": refs, "issues": w.Gaps, "next_actions": w.Actions})
}

func (w *WorkflowResult) readFailure(err error, recheck bool) error {
	switch {
	case recheck && errors.Is(err, errWorkflowScope):
		w.block("recheck_scope_changed")
		w.Verification.ComparisonReason = "scope_or_clock_mismatch"
	case errors.Is(err, environment.ErrGenerationChanged):
		w.block("collection_changed")
	case errors.Is(err, errNotIndexed):
		w.block("projection_unavailable")
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, environment.ErrReplayUnavailable):
		w.block("collection_unavailable")
	default:
		return err
	}
	return nil
}

func (w *WorkflowResult) finish(managed bool) {
	w.summarize()
	w.guide()
	if w.Collection == "" && len(w.Actions) == 0 && w.Scope.Environment != "" {
		args := obj{"limit": 5}
		if !managed {
			args["environment"] = w.Scope.Environment
		}
		w.Actions = []NextAction{{Operation: "fabric.collections", Reason: "inspect_available_collections", Arguments: args, Permissions: []string{"read"}}}
	}
}

func (w *WorkflowResult) run(ctx context.Context, db *sql.DB, path, action string, q WorkflowRequest, caller op.Caller) error {
	r := reader{path: path, caller: caller, operation: "workflow." + q.Task, action: action, page: emptyPage(q.Collection), now: time.Now().UTC(), limit: q.Limit,
		q: InsightRequest{Environment: q.Environment, Collection: q.Collection, Region: q.Region, VRF: q.VRF, VLAN: q.VLAN, VNI: q.VNI, Limit: q.Limit, Cursor: q.Cursor}}
	if err := r.selectMembers(ctx, db); err != nil {
		return err
	}
	if !caller.Managed {
		for _, field := range op.IdentityFields() {
			if caller.Fields[field] {
				w.Scope.Fields = append(w.Scope.Fields, field)
			}
		}
	}
	w.Scope.Devices = len(r.keys)
	if err := w.resolveInputs(ctx, db, &r, q); err != nil {
		return err
	}
	if w.Choose != "" || w.GapCount > 0 {
		return w.unconfirmedPath(ctx, db, &r, q)
	}
	if q.membership != "" && q.membership != r.membership() {
		return errWorkflowScope
	}
	// Bind the entire business request, including its comparison, to each cursor.
	pin := q.withoutPages()
	raw, _ := json.Marshal(pin)
	r.operation += "." + r.token("request", string(raw))
	if err := r.fitPage(ctx, func() error {
		r.refreshGaps = make(map[string][]string)
		return r.readSelected(ctx, db)
	}); err != nil {
		return err
	}
	w.TaskPage = r.page.TaskPage
	if w.Task == "status" && r.caller.Fields["hostname"] {
		w.labelDevices(&r)
	}
	if err := w.pageImpact(&r, q); err != nil {
		return err
	}
	if err := w.fullCounts(ctx, db, &r); err != nil {
		return err
	}
	if err := w.checkEvidence(ctx, db, &r, &q); err != nil {
		return err
	}
	if err := w.issueReference(&r, q); err != nil {
		return err
	}
	return w.followUps(&r, q)
}

func (w *WorkflowResult) block(code string) {
	w.Coverage = "partial"
	w.GapCount++
	if len(w.Gaps) < 8 {
		w.Gaps = append(w.Gaps, Gap{Code: code})
	} else {
		w.Gaps[7] = Gap{Code: code}
	}
}

func (w *WorkflowResult) fullCounts(ctx context.Context, db *sql.DB, r *reader) error {
	if w.Task == "status" {
		var total int
		err := db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE f.status='fail'), count(*) FILTER(WHERE f.status='unknown'), count(*)
   FROM fabric_evaluations f JOIN fabric_objects o USING(collection_id,subject)
   WHERE f.collection_id=?1 AND f.evaluation_id=?2 AND (?3 IS NULL OR o.device_key IN (SELECT value FROM json_each(?3)))`, r.q.Collection, r.page.Evaluation, r.selection()).Scan(&w.Confirmed, &w.Unknown, &total)
		if err != nil {
			return err
		}
		if total == 0 {
			w.block("no_assessments")
		}
		return nil
	}
	if w.Review == nil {
		return nil
	}
	switch w.Review.Verdict {
	case "fail", "blocked", "risky":
		w.Confirmed = 1
	case "unknown", "not_observed":
		w.Unknown = 1
	}
	if w.Differences > 0 {
		w.Confirmed = max(w.Confirmed, w.Differences)
	}
	return nil
}

func (w *WorkflowResult) summarize() {
	switch {
	case w.Choose == "" && w.GapCount > 0 && len(w.Gaps) > 0 && w.Gaps[0].Code == "cross_region_path_unverified":
		w.Summary = "两端属于不同区域，当前证据无法证明跨区路径"
	case w.Choose != "" && len(w.Candidates) > 0:
		w.Summary = "对象有多个匹配，请选择转发域或设备后继续"
	case w.Choose != "":
		w.Summary = "所选范围没有可确认的对象，请核对对象和范围"
	case w.Confirmed > 0:
		w.Summary = "发现异常，请核对影响范围和证据"
	case w.Status() == "partial":
		w.Summary = "现有证据不足以确认结论"
	case w.Task == "impact":
		w.Summary = "维护条件已核验，业务影响仍需核对"
	case w.Task == "path":
		w.Summary = "路径模型检查通过，业务连通性待验证"
	case w.Task == "locate":
		w.Summary = "已找到终端观测，请区分本地接入与远端学习"
	default:
		w.Summary = "本次检查范围内未发现已确认异常"
	}
	if w.Confirmed > 0 && (w.GapCount > 0 || w.Unknown > 0) {
		w.Summary += "，仍有待核项"
	}
}

type scopeHistory struct{ reason, history string }

// Zero observations in a new batch are never replaced by historical data.
// A smaller or different authorized roster also needs an explicit warning.
func (q *WorkflowRequest) latestScope(ctx context.Context, path string) (string, scopeHistory, error) {
	allow := op.DeviceAuthorization(ctx)
	batches, rosters, err := environment.ListScopedRosters(ctx, path, environment.CollectionRef{Environment: q.Environment, Module: "fabric"}, 8, func(d nd.Device) bool {
		return (q.Region == "" || d.Site == q.Region) && (allow == nil || allow("fabric", d.Clone()))
	})
	var h scopeHistory
	if err != nil || len(batches) == 0 {
		return q.Collection, h, err
	}
	at := 0
	if q.Collection != "" {
		at = slices.IndexFunc(batches, func(b environment.BatchSummary) bool { return b.ID == q.Collection })
		if at < 0 {
			return q.Collection, h, nil
		}
	}
	top := batches[at]
	keys := rosters[top.ID]
	slices.Sort(keys)
	largest := top.Members
	for _, b := range batches[at+1:] {
		if b.Members > largest {
			h = scopeHistory{"narrower_collection", b.ID}
			largest = b.Members
			continue
		}
		if b.Members != top.Members || h.reason != "" {
			continue
		}
		prior := rosters[b.ID]
		slices.Sort(prior)
		if !slices.Equal(keys, prior) {
			h = scopeHistory{"membership_changed", b.ID}
			continue
		}
		if h.history == "" && b.Failed == 0 {
			h.history = b.ID
		}
	}
	return top.ID, h, nil
}

// Keep anonymous IDs when an authorized hostname is missing or ambiguous.
func (w *WorkflowResult) labelDevices(r *reader) {
	names := map[string]string{}
	counts := map[string]int{}
	for _, m := range r.members {
		if _, ok := slices.BinarySearch(r.keys, m.key); !ok {
			continue
		}
		label := term.SingleLine(m.device.Name)
		names[r.deviceID(m.key)] = label
		counts[label]++
	}
	for i, f := range w.Findings {
		if name := names[f.Subject.Scope.Device]; counts[name] == 1 {
			w.Findings[i].DisplayDevice = name
		}
	}
}
