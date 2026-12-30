package app

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	op "github.com/gatework/netops/v2/operator"
)

var errWorkflowScope = fmt.Errorf("workflow membership changed: %w", op.ErrDenied)

// References have no storage or collection side effects. The deployment's
// scoped key changes with the actor, token, environment, grants or field mask.
// Encrypt even authorized operands so an opaque continuation never leaks IPs.
type workflowEnvelope struct {
	Region     string          `json:"r,omitempty"`
	Warning    string          `json:"w,omitempty"`
	History    string          `json:"h,omitempty"`
	Query      WorkflowRequest `json:"q"`
	Membership string          `json:"m"`
	Until      int64           `json:"t"`
}

func workflowCipher(c op.Caller) (cipher.AEAD, error) {
	if len(c.Key) != 32 {
		return nil, op.ErrDenied
	}
	mac := hmac.New(sha256.New, c.Key)
	mac.Write([]byte("gatework/fabric/workflow/context/v1"))
	b, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func (q *WorkflowRequest) withoutPages() WorkflowRequest {
	pin := *q
	pin.Cursor, pin.RefreshCursor, pin.AccessCursor, pin.ContextRef = "", "", "", ""
	return pin
}

func (r *reader) membership() string {
	return r.token("workflow.members", strings.Join(r.keys, "\x00"))
}

func (w *WorkflowResult) issueReference(r *reader, q WorkflowRequest) error {
	a, err := workflowCipher(r.caller)
	if err != nil {
		return err
	}
	until := r.now.Add(30 * time.Minute).Unix()
	if q.deadline != 0 && q.deadline < until {
		until = q.deadline
	}
	body, err := json.Marshal(workflowEnvelope{Region: w.Scope.Region, Warning: q.priorWarning, History: q.priorHistory, Query: q.withoutPages(), Membership: r.membership(), Until: until})
	if err != nil {
		return err
	}
	sealed := a.Seal(nil, nil, body, nil) // #nosec G407 -- NewGCMWithRandomNonce generates and prepends a fresh nonce and requires an empty nonce argument.
	w.ContextRef = base64.RawURLEncoding.EncodeToString(sealed)
	w.ContextExpires = time.Unix(until, 0).UTC().Format(time.RFC3339)
	return nil
}

// ResolveWorkflow unwraps an existing request. Only paging is permitted on a
// continuation. Device access is checked again in the pinned read transaction.
func ResolveWorkflow(ctx context.Context, q WorkflowRequest) (WorkflowRequest, error) {
	if q.Cursor != "" && (q.RefreshCursor != "" || q.AccessCursor != "") || q.RefreshCursor != "" && q.AccessCursor != "" {
		return WorkflowRequest{}, op.ErrArguments
	}
	if q.Recheck && (q.ContextRef == "" || q.Cursor != "" || q.RefreshCursor != "" || q.AccessCursor != "") {
		return WorkflowRequest{}, op.ErrArguments
	}
	if q.ContextRef == "" {
		return q, nil
	}
	if q.Task != "" || q.Source != "" || q.SourceID != "" || q.Target != "" || q.TargetID != "" || q.Region != "" || q.Collection != "" || q.Previous != "" || q.VRF != "" || q.VNI != 0 || q.VLAN != 0 || q.Limit != 0 || len(q.ContextRef) > 4096 {
		return WorkflowRequest{}, op.ErrArguments
	}
	c, ok := op.CallerFrom(ctx)
	if !ok || c.Environment != q.Environment || c.Managed && op.DeviceAuthorization(ctx) == nil {
		return WorkflowRequest{}, op.ErrDenied
	}
	a, err := workflowCipher(c)
	if err != nil {
		return WorkflowRequest{}, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(q.ContextRef)
	if err != nil {
		return WorkflowRequest{}, op.ErrArguments
	}
	body, err := a.Open(nil, nil, raw, nil)
	var state workflowEnvelope
	if err != nil || json.Unmarshal(body, &state) != nil || state.Query.Environment != q.Environment || state.Query.Collection == "" || state.Membership == "" || time.Now().Unix() >= state.Until {
		return WorkflowRequest{}, op.ErrDenied
	}
	result := state.Query
	if q.Recheck && state.Region != "" {
		result.Region = state.Region
	}
	result.priorWarning, result.priorHistory = state.Warning, state.History
	result.Cursor, result.AccessCursor, result.RefreshCursor = q.Cursor, q.AccessCursor, q.RefreshCursor
	result.boundaries, result.changeRoot = q.boundaries, q.changeRoot
	result.membership, result.deadline = state.Membership, state.Until
	return result, nil
}

// guide gives the operator one next decision. A historical observation or a
// successful device check cannot confirm application availability.
func (w *WorkflowResult) guide() {
	for _, g := range w.Gaps {
		if g.Code == "change_pending" {
			w.Summary = "变更执行未决，当前网络状态待核"
			w.Guidance = "先核对原执行回执并完成复验，暂缓新的检修操作。"
			return
		}
	}
	for _, g := range w.Gaps {
		switch g.Code {
		case "collection_unavailable", "projection_unavailable", "no_assessments":
			w.Summary = "未评估，当前范围缺少可用证据"
			w.Guidance = "请先核对环境和区域，查看已有批次或申请采集。"
		case "recheck_scope_changed":
			w.Summary = "新批次与原任务的可见设备范围不一致，无法复验"
			w.Guidance = "请核对设备范围和当前授权。单机补采不能证明整个区域已恢复。"
			return
		case "collection_changed":
			w.Guidance = "证据已变化，请重新查询原任务。"
		case "pinned_intent_required":
			w.Guidance = "请选择已绑定网络意图的采集批次，才能核实冗余和接管能力。"
		case "change_invalidated":
			w.Summary = "变更前证据已失效，当前网络状态待核"
			w.Guidance = "预览本次核查所需的设备和维度，授权补采后重新评估。"
			return
		case "narrower_collection", "membership_changed":
			w.Guidance = "本次采集与此前范围不一致，请核对设备清单。历史批次仅供参考。"
		}
	}
	if w.Choose != "" || w.Guidance != "" {
		return
	}
	if w.Task == "impact" {
		switch {
		case w.Confirmed > 0:
			w.Summary = "建议暂缓检修，已发现网络风险"
		case w.Status() != "ok":
			w.Summary = "检修条件待核，现有证据不足"
		default:
			w.Summary = "本次网络检查通过，仍需核对业务影响并由人工审批"
		}
	}
	switch {
	case w.RefreshTargets > 0:
		w.Guidance = "先预览补采范围，确认后再补采并重算本次任务。"
	case w.Task == "impact":
		w.Guidance = "先核查单归端口和接管条件，再按终端查看业务依赖。未绑定的业务保留待核。"
	case w.Task == "path":
		w.Guidance = "按通信方向和服务核对策略，再通过独立业务测试确认连通性。"
	case w.Task == "locate" && w.Scope.Target != "":
		w.Guidance = "核对接入端口与转发域，必要时继续检查路径或接入设备。"
	}
}
