package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Resource previews read the chosen intent. Only the save variants may update
// the environment's configured intent and publish a reviewed plan.
func resourceTasks() []task {
	const record = " snapshot ticket requester reason window tz ttl"
	provisions := []task{
		{path: "network.add", flags: "region vlan vni name tenant gateway acl-in switch", required: "region", description: "新增分布式网关"},
		{path: "network.remove", flags: "region vlan force", required: "region vlan", description: "下线网络"},
		{path: "tenant.add", flags: "region name l3vni vlan", required: "region name", description: "新增租户 VRF"},
		{path: "switch.add", flags: "region name mgmt role model uplink vpc-peer peer-link peer-link-port", required: "region name mgmt", description: "登记交换机"},
		{path: "switch.remove", flags: "name", required: "name", description: "下线交换机"},
		{path: "port.release", flags: "switch port", required: "switch port", description: "回收端口"},
	}
	tasks := make([]task, 0, 2*len(provisions)+7)
	for _, p := range provisions {
		p.flags += record
		preview := p
		preview.files, preview.effect = "intent", "read"
		preview.description = "仅预览" + p.description + "的意图差异、分配结果及计划"
		p.description = p.description + "，保存所选环境的正式意图并生成本地计划"
		tasks = append(tasks, preview, saveResource(p))
	}
	assign := task{path: "assign", flags: "switch port member link server network dual region tenant vlan vpc-domain plane mode vlans native-vlan port-channel description expect-mac expect-neighbor profile edge mtu extend-networks" + record}
	preview := assign
	preview.files, preview.effect = "intent file", "read"
	preview.description = "预览服务器接线、端口分配和配置命令。可按 server、network 与 dual 推荐双归，返回排除原因"
	assign.files = "file"
	assign.description = "保存接线分配到正式意图，生成本地计划。自动选口须传回预览时的 snapshot 与 revision"

	template := task{path: "template", effect: "plan+save", flags: "snapshot reference style", files: "intent", description: "从配置备份生成可填写的服务器接线模板"}
	template.fields = map[string]any{"format": map[string]any{
		"type": "string", "enum": []string{"yaml", "xlsx"}, "default": "yaml", "description": "接线模板工件的文件格式",
	}}
	return append(tasks, preview, saveResource(assign),
		nativeResource(template, "servers.yaml"),
		task{path: "template", action: "list", effect: "read", flags: "snapshot", files: "intent", fixed: []string{"--list"}, description: "列出备份中的接入样式、样板接口、差异和样本数"},
		nativeResource(task{path: "adopt", effect: "plan+save", flags: "snapshot subnet-bits", description: "从快照反推意图草稿并列出冲突，导出 YAML"}, "intent.yaml"),
		nativeResource(task{path: "baseline.derive", effect: "plan+save", flags: "snapshot subnet-bits", files: "intent", description: "按现网多数值推导基线，导出 YAML 草稿"}, "baseline.yaml"),
		task{path: "switch.day0", direct: day0, finish: publishResource, effect: "plan+save", flags: "name", required: "name", files: "intent", description: "导出指定交换机的原生 day-0 配置"},
	)
}

func saveResource(t task) task {
	t.action, t.effect, t.finish = "save", "plan+save", savedResource
	t.fixed = []string{"--save"}
	t.flags += " revision confirm idempotency-key"
	t.required = strings.TrimSpace(t.required + " revision confirm")
	t.description += "。须复用正式意图预览的 revision、snapshot，并将 preview_digest 作为 confirm。禁止设备下发"
	return t
}

func nativeResource(t task, name string) task {
	template := t.path == "template"
	t.prepare = func(i *invocation) error {
		file := name
		if template {
			switch i.input["format"] {
			case nil, "yaml":
			case "xlsx":
				file = "servers.xlsx"
			default:
				return errors.New("template format must be yaml or xlsx")
			}
		}
		i.extra = append(i.extra, "--output="+filepath.Join(i.files.WorkDir(), file))
		return nil
	}
	t.finish = publishResource
	return t
}

func publishResource(i *invocation, doc map[string]any) (map[string]any, error) {
	result, err := resourceResult(doc)
	if err != nil {
		return nil, err
	}
	path, _ := result["path"].(string)
	if path == "" {
		if doc["status"] == "ok" {
			return nil, errors.New("missing native output receipt")
		}
		return doc, nil
	}
	name := filepath.Base(path)
	if path != filepath.Join(i.files.WorkDir(), name) {
		return nil, errors.New("unexpected native output path")
	}
	ref, err := i.files.PublishNamedFile(i.ctx, name)
	if err == nil {
		i.refs[path] = ref
	}
	if err != nil {
		return nil, err
	}
	result["path"] = ref
	doc["artifacts"] = []string{ref}
	return doc, nil
}

func savedResource(_ *invocation, doc map[string]any) (map[string]any, error) {
	result, err := resourceResult(doc)
	if err != nil {
		return nil, err
	}
	// The CLI returns its local plan directory for shell users. Linked callers
	// use plan_id with change.show, verify, or the operator handoff.
	delete(result, "plan_path")
	switch result["code"] {
	case "intent_changed", "preview_changed", "owner_unconfirmed", "intent_publish_pending", "plan_index_pending", "plan_recovery_refused":
		doc["issues"] = []any{map[string]any{"code": result["code"], "message": result["message"]}}
	}
	return doc, nil
}

func resourceResult(doc map[string]any) (map[string]any, error) {
	switch v := doc["result"].(type) {
	case nil:
		return map[string]any{}, nil
	case map[string]any:
		return v, nil
	case json.RawMessage:
		var result map[string]any
		if len(v) != 0 {
			dec := json.NewDecoder(bytes.NewReader(v))
			dec.UseNumber()
			if err := dec.Decode(&result); err != nil {
				return nil, err
			}
		}
		doc["result"] = result
		return result, nil
	default:
		return nil, fmt.Errorf("unexpected resource receipt type %T", v)
	}
}
