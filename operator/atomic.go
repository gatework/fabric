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
func insightRoutes() []atomicRoute {
	return []atomicRoute{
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
		{"reference.list", "读取本批次采集前固定的已审核基线和意图版本、摘要。"},
		{"baseline.evaluate", "检查批次内指定设备对已审核分层基线的偏离。"},
		{"baseline.explain", "按设备解释基线偏离，可用 attribute 选择配置项。"},
		{"intent.drift", "比较设备配置与该批次绑定的已审核网络意图。"},
		{"region.evaluate", "核查完整区域的固定批次，缺少成员、授权或审核依据时保留未知。"},
		{"capacity.inspect", "读取单项资源用量、上限及证据。未观测的用量不是零。"},
		{"bgp.peer", "按设备或邻居对象核实 EVPN 会话、AS 及前缀数。"},
		{"ospf.neighbor", "按设备或邻接对象核实 OSPF 邻居状态。"},
		{"interface.inspect", "读取接口对象的运行状态。"},
		{"portchannel.inspect", "读取聚合口和物理成员的捆绑状态。"},
		{"path.trace", "用同一批次两个已消歧的 endpoint 或 ip_binding 对象核查路径。"},
		{"maintenance.assess", "核查一个授权设备的维护影响、双归属及备侧接管。"},
		{"risk.explain", "按规则及对象解释固定评估和证明引用。"},
		{"risk.recheck", "按规则、对象和两个评估 ID 复核风险。vPC 成员恢复须配置和运行证据均推进且在过去 15 分钟内，缺证不能销项。"},
		{"collection.quality", "按授权设备查看固定批次的命令完成度、采样跨度与中断。"},
		{"retry.review", "复核补采批次与原批次的关系及命令恢复情况，保留历史风险。"},
		{"evidence.gaps", "按授权设备分页读取缺证明细，补采前先预览。"},
	}
}

// IsAtomic identifies the directly callable Fabric operations. Permission
// projection still takes place independently for every caller.
func IsAtomic(id string) bool {
	if id == "fabric.refresh.one" {
		return true
	}
	for _, route := range insightRoutes() {
		if "fabric."+route.action == id {
			return true
		}
	}
	return false
}

func atomicOperations(s scope) []op.Operation {
	routes := insightRoutes()
	out := make([]op.Operation, 0, len(routes))
	output := op.ResultSchemaFor[app.Insight]()
	for _, route := range routes {
		schema := app.InsightInput(route.action, s.bound)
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
