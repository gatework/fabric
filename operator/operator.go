// Package operator exposes Fabric operations to linked clients.
package operator

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	domain "github.com/gatework/fabric/internal/cli"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/netops/v2/store/artifact"
)

// Operations returns operations for the environment selected by a suite client.
func Operations() []op.Operation { return catalog(scope{}) }

// OperationsForEnvironment binds every invocation to the serving environment
// and confines client-supplied files to its artifact directory.
func OperationsForEnvironment(environment, artifactRoot string) []op.Operation {
	// A linked invocation can only hand off a device write to a human.
	// Do not install callbacks that a host could enable as managed writes.
	return catalog(scope{environment: environment, artifacts: artifactRoot, bound: true})
}

type scope struct {
	environment, artifacts string
	bound                  bool
}

type task struct {
	path, action, effect, flags, files, required, operands, description string
	fixed                                                               []string
	fields                                                              map[string]any
	prepare                                                             func(*invocation) error
	direct                                                              func(*invocation) (any, error)
	finish                                                              func(*invocation, map[string]any) (map[string]any, error)
}

func tasks() []task {
	const checkFlags = "snapshot previous subnet-bits fail-on region severity switch verbose"
	const changeRecord = "ticket requester reason window tz ttl"
	return append([]task{
		{path: "backup", effect: "read", flags: checkFlags, files: "intent baseline policy"},
		{path: "check", effect: "read", flags: checkFlags, files: "intent baseline policy"},
		{path: "port.free", effect: "read", flags: "snapshot switch subnet-bits", files: "intent"},
		{path: "cache.status", effect: "read"},
		{path: "status", effect: "read", flags: "region verbose fail-on snapshot subnet-bits", files: "intent baseline"},
		{path: "locate", effect: "read", operands: "target", flags: "snapshot subnet-bits region vrf vlan vni", files: "intent"},
		{path: "path", effect: "read", operands: "source destination", flags: "snapshot subnet-bits src-region dst-region src-vrf dst-vrf src-vlan dst-vlan src-vni dst-vni", files: "intent"},
		{path: "capacity", effect: "read", flags: "snapshot subnet-bits region max-vlans max-macs max-nve-peers max-port-channels top", files: "intent"},
		{path: "topology", effect: "read", flags: "region detail matrix all switch verbose snapshot subnet-bits", files: "intent"},
		{path: "switch.show", effect: "read", operands: "target", flags: "snapshot subnet-bits verbose", files: "intent baseline"},
		{path: "impact", effect: "read", operands: "target", flags: "snapshot subnet-bits verbose", files: "intent"},
		{path: "diff", effect: "read", flags: "from snapshot subnet-bits switch verbose", files: "intent", required: "from"},
		{path: "parse", direct: parseCapture, effect: "read", files: "file", required: "file", flags: "show"},
		{path: "cache.import", effect: "collect", files: "file", required: "file"},
		{path: "cache.import", action: "preview", effect: "read", files: "file", required: "file", fixed: []string{"--dry-run"}, description: "预览固定快照导入的成员、类型和摘要。"},
		{path: "collect", effect: "collect", flags: "all configured-members dimension dry-run host max-age parallel", files: "intent"},
		{path: "collect", action: "preview", effect: "read", flags: "all configured-members dimension host", files: "intent", fixed: []string{"--dry-run"}, description: "预览目标、配置依赖和条件采集维度。"},
		{path: "settings.show", effect: "read"},
		{path: "settings.validate", effect: "read", files: "file"},
		{path: "settings.import", effect: "operator_cli", flags: "replace"},
		{path: "settings.import", action: "preview", effect: "read", flags: "replace", files: "file", required: "file", fixed: []string{"--dry-run"}},
		{path: "snapshot.list", effect: "read"},
		{path: "snapshot.show", effect: "read", operands: "target"},
		{path: "change", action: "plan_preview", effect: "plan", flags: "region switch snapshot subnet-bits prune save-startup wave-size no-canary " + changeRecord, files: "intent baseline", fixed: []string{"--plan"}, description: "离线预览完整变更计划，不保存、不连接设备。"},
		{path: "change", action: "plan", effect: "plan+save", flags: "region switch snapshot subnet-bits prune save-startup wave-size no-canary " + changeRecord, files: "intent baseline", fixed: []string{"--save-plan"}, description: "离线规划并保存本地计划供审阅，不连接设备。"},
		{path: "change", action: "rollback_plan", effect: "verify+plan+save", flags: "switch rollback-from save-startup " + changeRecord, required: "rollback-from switch", fixed: []string{"--plan", "--save-plan", "--live"}, description: "回读原执行设备并生成 checkpoint 恢复计划，需要 verify、plan 和 save 授权。"},
		{path: "change", action: "show", effect: "read", flags: "format"},
		{path: "change", action: "apply", effect: "operator_cli"},
		{path: "change", action: "verify", effect: "verify"},
	}, resourceTasks()...)
}

type invocationKey struct{}

func catalog(s scope) []op.Operation {
	var routes []op.Route
	definitions := map[string]task{}
	for _, t := range tasks() {
		id := "fabric." + t.path
		if t.action != "" {
			id += "." + t.action
		}
		definitions[id] = t
		routes = append(routes, op.Route{Path: t.path, Action: t.action, Effect: t.effect, Flags: t.flags, Operands: t.operands, Fixed: t.fixed})
	}
	ops := op.Catalog(domain.OperatorCommands(), func(ctx context.Context, args []string, out, errOut io.Writer) int {
		c, ok := ctx.Value(invocationKey{}).(*invocation)
		if !ok {
			return domain.ExitError
		}
		return c.run(args, out, errOut)
	}, routes)
	// The CLI also has local-only commands (e.g. intent migration). Publish
	// only routes with explicit input, effect and file-handling declarations.
	ops = slices.DeleteFunc(ops, func(item op.Operation) bool {
		_, declared := definitions[item.ID]
		return !declared
	})
	for i := range ops {
		declareResult(&ops[i])
		configure(&ops[i], s, definitions[ops[i].ID])
	}
	ops = append(ops, replay.Operations(ops, "fabric", s.environment, s.bound)...)
	ops = append(ops, modelOperation(s), reprojectOperation(s))
	ops = append(ops, atomicOperations(s)...)
	ops = append(ops, workflowOperation(s), refreshOne(s, ops), workflowRefreshOperation(s, ops, false), workflowRefreshOperation(s, ops, true))
	for i := range ops {
		ops[i] = ops[i].WithResultVersions(resultVersion(ops[i].ID))
	}
	return managedAccess(patrol.BindWithReview(ops, "fabric", ReadPatrol, s.environment))
}

func resultVersion(id string) int {
	if IsAtomic(id) {
		return app.InsightVersion(id)
	}
	switch id {
	case "fabric.locate", "fabric.path", "fabric.capacity":
		return 2
	default:
		return 1
	}
}

func configure(item *op.Operation, s scope, t task) {
	fields, _ := item.InputSchema["properties"].(map[string]any)
	if t.description != "" {
		item.Description = t.description
	}
	if t.effect == "operator_cli" {
		handoff(item, s, t.path, fields)
		return
	}
	if len(t.fixed) > 0 && t.action == "" {
		item.Route = append(item.Route, t.fixed...)
	}

	if s.bound {
		delete(fields, "environment")
	}
	for name := range strings.FieldsSeq(t.files) {
		fields[name] = map[string]any{"type": "string", "minLength": 1, "description": "当前环境 artifacts 中的相对引用"}
	}
	maps.Copy(fields, t.fields)
	if t.path == "capacity" {
		fields["top"] = map[string]any{"type": "integer", "minimum": 1, "default": 5, "description": "每区域按利用率降序返回的交换机数量"}
	}
	if t.path == "collect" {
		var names []string
		for _, id := range device.Dimensions() {
			names = append(names, string(id))
		}
		fields["dimension"] = map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": names}, "minItems": 1, "maxItems": len(names), "description": "采集维度。自动包含配置，省略时读取全部及可选 VRF 信息。"}
	}
	if t.path == "change" && t.action == "show" {
		fields["format"] = map[string]any{"type": "string", "enum": []string{"json", "markdown"}, "description": "已执行回执支持原生 Markdown 复盘，计划摘要使用 JSON"}
	}
	if t.action == "verify" {
		fields["reference"] = map[string]any{"type": "string", "pattern": "^[a-f0-9]{32}$"}
	}
	if t.path == "change" && (t.action == "plan_preview" || t.action == "plan") {
		item.Route = []string{"fabric", "change", "--plan"}
		if t.action == "plan" {
			item.Route = append(item.Route, "--save-plan")
		}
	}
	if t.action == "rollback_plan" {
		fields["rollback-from"] = map[string]any{"type": "string", "pattern": "^[a-f0-9]{32}$"}
		fields["switch"] = map[string]any{"type": "array", "minItems": 1, "maxItems": 1, "items": map[string]any{"type": "string"}}
		item.Route = []string{"fabric", "change", "--plan", "--save-plan", "--live", "--rollback-from", "EXECUTION_ID", "--switch", "IP"}
	}
	if len(t.fixed) > 0 {
		item.Usage = strings.Join(item.Route, " ")
	}
	for _, name := range []string{"previous", "revision", "confirm"} {
		if field, ok := fields[name].(map[string]any); ok {
			field["pattern"] = "^[a-f0-9]{64}$"
		}
	}
	required, _ := item.InputSchema["required"].([]string)
	for name := range strings.FieldsSeq(t.required) {
		if !slices.Contains(required, name) {
			required = append(required, name)
		}
	}
	if len(required) > 0 {
		item.InputSchema["required"] = required
	}
	bindInvocation(item, s, t, required, fields)
}

func handoff(item *op.Operation, s scope, path string, fields map[string]any) {
	if s.bound {
		delete(fields, "environment")
	} else {
		fields["environment"] = map[string]any{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$", "x-gatework-cli-flag": "environment"}
	}
	var operand string
	if path == "change" {
		operand = "reference"
		fields[operand] = map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$", "x-gatework-cli-placeholder": "PLAN_ID"}
		item.Route = []string{"fabric", "change", "--show", "PLAN_ID"}
		item.Description = "交由人工审阅计划并核对执行归属、风险与审批，不自动下发。"
	} else {
		operand = "file"
		fields["file"] = map[string]any{"type": "string", "minLength": 1, "pattern": `^[^./\\\x00\r\n][^/\\\x00\r\n]*(/[^./\\\x00\r\n][^/\\\x00\r\n]*)*$`, "x-gatework-cli-placeholder": "FILE"}
		fields["replace"] = map[string]any{"type": "boolean", "x-gatework-cli-flag": "replace"}
		item.Description += "。请在所选环境的 artifacts 目录下执行，安装到当前用户的 Fabric 默认设置。"
		item.Route = []string{"fabric", "settings", "import"}
	}
	if s.bound && s.environment != "" {
		item.Route = append(item.Route, "--environment", s.environment)
	}
	if operand == "file" {
		item.Route = append(item.Route, "--", "FILE")
	}
	item.InputSchema["required"] = []string{operand}
	item.Usage = strings.Join(item.Route, " ")
	route := *item
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		for key := range args {
			if fields[key] == nil {
				return invalid(item.ID), nil
			}
		}
		value, ok := args[operand].(string)
		if !ok || operand == "file" && !artifact.ValidRef(value) || operand == "reference" && !evidence.Digest(value).Valid() {
			return invalid(item.ID), nil
		}
		if raw, ok := args["replace"]; ok {
			if _, ok := raw.(bool); !ok {
				return invalid(item.ID), nil
			}
		}
		return op.HandoffWithArguments(route, args), ctx.Err()
	}
}

func validFields(in, fields map[string]any, required []string) bool {
	for key := range in {
		if fields[key] == nil {
			return false
		}
	}
	return !slices.ContainsFunc(required, func(key string) bool { return in[key] == nil })
}

func bindInvocation(item *op.Operation, s scope, t task, required []string, fields map[string]any) {
	invoke, id := item.Invoke, item.ID
	validate := op.InputValidator(item.InputSchema)
	item.Invoke = func(ctx context.Context, in map[string]any) (map[string]any, error) {
		if !validFields(in, fields, required) {
			return invalid(id), nil
		}
		if inspection(t.path) && validate(in) != nil {
			return invalid(id), nil
		}
		c, args, err := s.prepare(ctx, t, in)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, errArgument) {
				return invalid(id), nil
			}
			return nil, err
		}
		defer c.files.Close()
		var doc map[string]any
		if inspection(t.path) {
			doc, err = c.inspect(id)
		} else if t.direct != nil {
			doc, err = c.directResult(id)
		} else {
			doc, err = invoke(context.WithValue(ctx, invocationKey{}, c), args)
		}
		if err != nil {
			return nil, err
		}
		if t.finish != nil {
			doc, err = t.finish(c, doc)
		}
		if err == nil {
			err = c.restoreReferences(doc)
		}
		return doc, err
	}
}

var errArgument = errors.New("invalid operation argument")

func invalid(id string) map[string]any {
	return map[string]any{"schema": resultSchema(id), "status": "invalid", "result": nil, "evidence": []any{}, "issues": []any{map[string]string{"code": "invalid_arguments"}}, "next_actions": []any{}}
}
