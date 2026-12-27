package operator

import (
	"cmp"
	"context"
	"encoding/json"
	"os"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

type atomicRoute struct{ action, description string }

// Atomic operations consume typed, fixed evidence. They deliberately have no
// CLI runner, implicit refresh, output path, or device command parameter.
func atomicOperations(s scope) []op.Operation {
	routes := []atomicRoute{
		{"object.resolve", "按对象种类、区域或转发域解析批次内的授权对象，返回稳定关联 ID。"},
		{"fact.list", "读取对象的单项观测事实与证据引用。"},
		{"relation.list", "读取对象之间的有向关系和原始观测引用。"},
		{"evidence.explain", "核对一条引用的原始时间、身份和覆盖质量，不返回原文。"},
		{"endpoint.attachments", "按作用域区分本地接入口、vPC 对端学习和远端 VTEP。"},
		{"segment.inspect", "检查 VLAN、VNI、SVI 作用域与运行事实。"},
		{"vpc.inspect", "检查 vPC 域、邻接、聚合成员和一致性事实。"},
		{"evpn.route", "读取固定批次中 EVPN 路由的地址绑定及下一跳。"},
		{"nve.peer", "检查 NVE 对端的运行状态与证据。"},
		{"risk.evaluate", "读取冻结规则对每个对象的判定，含通过和未知。"},
		{"risk.list", "分页列出已发现的风险和未确认判定。"},
		{"risk.compare", "对比两个评估 ID，仅以更新且可比的正面观测确认恢复。"},
		{"diagnose", "综合固定证据的风险和缺口，建议最小补采范围。"},
		{"change.preview", "从同批次两台设备的固定配置预览 VNI 映射或网关增量，不保存或执行。"},
	}
	out := make([]op.Operation, 0, len(routes))
	output := op.ResultSchemaFor[app.Insight]()
	for _, route := range routes {
		schema := atomicInput(route.action, s.bound)
		validate := op.InputValidator(schema)
		id := "fabric." + route.action
		item := op.Operation{ID: id, Description: route.description, Effect: "read", InputSchema: schema, OutputSchema: output}
		if route.action == "change.preview" {
			item.Effect = "plan"
		}
		item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			if err := validate(args); err != nil {
				return nil, err
			}
			var q app.InsightRequest
			body, err := json.Marshal(args)
			if err != nil || json.Unmarshal(body, &q) != nil {
				return nil, op.ErrArguments
			}
			path, err := insightPath(ctx, s, &q)
			if err != nil {
				return nil, err
			}
			page, err := app.ReadInsight(ctx, path, route.action, q)
			if err != nil {
				return nil, err
			}
			if s.bound {
				for _, action := range page.Actions {
					delete(action.Arguments, "environment")
				}
			}
			return page.Document(id, term.RequestID(ctx)), nil
		}
		out = append(out, item)
	}
	return out
}

func insightPath(ctx context.Context, s scope, q *app.InsightRequest) (string, error) {
	home, _ := os.UserHomeDir()
	layout := bootstrap.Env{App: "fabric", Home: home, Environ: bootstrap.Environ(os.Environ())}
	var err error
	if s.bound {
		q.Environment = cmp.Or(s.environment, "default")
	} else {
		q.Environment, _, _, err = layout.ApplicationEnvironment(ctx, q.Environment)
		if err != nil {
			return "", err
		}
	}
	return environment.Path(layout.DatabaseTarget(q.Environment), q.Environment)
}

func atomicInput(action string, bound bool) map[string]any {
	type obj = map[string]any
	identifier := obj{"type": "string", "minLength": 1, "maxLength": 160, "pattern": "^[a-zA-Z0-9_.:-]+$"}
	fields := obj{"collection_id": identifier, "limit": obj{"type": "integer", "minimum": 1, "maximum": 100}, "cursor": identifier, "subject_id": identifier, "region": identifier, "vrf": identifier, "vlan": obj{"type": "integer", "minimum": 1, "maximum": 4094}, "vni": obj{"type": "integer", "minimum": 1, "maximum": 16777214}}
	required := []string{"collection_id"}
	switch action {
	case "object.resolve":
		fields["kind"] = identifier
		for _, k := range []string{"ip", "mac", "name"} {
			fields[k] = obj{"type": "string", "minLength": 1, "maxLength": 253}
		}
	case "fact.list":
		fields["attribute"] = identifier
		fields["fields"] = obj{"type": "array", "items": identifier, "minItems": 1, "maxItems": 16, "uniqueItems": true}
	case "relation.list":
		fields["predicate"] = identifier
	case "risk.list", "risk.evaluate", "diagnose":
		fields["evaluation_id"] = identifier
		fields["rule_id"] = identifier
		if action == "diagnose" {
			fields["scenario"] = obj{"type": "string", "enum": []string{"endpoint", "segment", "overlay", "connectivity", "vpc", "maintenance"}}
		}
		fields["severity"] = obj{"type": "string", "enum": []string{"low", "medium", "high", "critical"}}
	case "evidence.explain":
		fields = obj{"collection_id": identifier, "evidence_id": identifier}
		required = append(required, "evidence_id")
	case "risk.compare":
		delete(fields, "collection_id")
		fields["before"], fields["after"] = identifier, identifier
		required = []string{"before", "after"}
	case "change.preview":
		fields = obj{"collection_id": identifier, "source_id": identifier, "target_id": identifier, "change": obj{"type": "string", "enum": []string{"svi_gateway_add", "vlan_vni_add"}}, "vni": fields["vni"]}
		required = append(required, "source_id", "target_id", "change", "vni")
	}
	if !bound {
		fields["environment"] = obj{"type": "string", "pattern": bootstrap.EnvironmentNamePattern}
	}
	return obj{"type": "object", "properties": fields, "required": required, "additionalProperties": false}
}
