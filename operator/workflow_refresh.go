package operator

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"

	"github.com/gatework/fabric/internal/app"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func refreshInput(bound, submit bool) map[string]any {
	schema := app.WorkflowInput(bound)
	fields, _ := schema["properties"].(map[string]any)
	for _, key := range []string{"cursor", "access_cursor", "refresh_cursor", "recheck"} {
		delete(fields, key)
	}
	schema["oneOf"] = []any{map[string]any{"required": []string{"task", "collection_id"}}, map[string]any{"required": []string{"context_ref"}}}
	if submit {
		fields["digest"] = map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{24}$"}
		schema["required"] = []string{"digest"}
	}
	return schema
}

func refreshRequest(ctx context.Context, s scope, args map[string]any, collect app.WorkflowCollector) (app.WorkflowRefresh, error) {
	var q app.WorkflowRequest
	raw, err := json.Marshal(args)
	if err != nil || json.Unmarshal(raw, &q) != nil {
		return app.WorkflowRefresh{}, op.ErrArguments
	}
	query := app.InsightRequest{Environment: q.Environment}
	path, err := insightPath(ctx, s, &query)
	if err != nil {
		return app.WorkflowRefresh{}, err
	}
	q.Environment = query.Environment
	digest, _ := args["digest"].(string)
	return app.RefreshWorkflow(ctx, path, workflowLayout(), q, digest, collect)
}

// WorkflowRefreshSelection lets a managed host freeze the exact devices and
// dimensions before authorization. It never dispatches the collection.
func WorkflowRefreshSelection(ctx context.Context, args map[string]any) (subjects, dimensions []string, err error) {
	c, ok := op.CallerFrom(ctx)
	if !ok || c.Environment == "" {
		return nil, nil, op.ErrDenied
	}
	if explicit, ok := args["environment"]; ok {
		if explicit != c.Environment {
			return nil, nil, op.ErrDenied
		}
		args = maps.Clone(args)
		delete(args, "environment")
	}
	if err := op.InputValidator(refreshInput(true, true))(args); err != nil {
		return nil, nil, err
	}
	p, err := refreshRequest(ctx, scope{bound: true, environment: c.Environment}, args, nil)
	if err != nil {
		return nil, nil, err
	}
	return p.Targets, p.Dimensions, nil
}

func workflowRefreshOperation(s scope, items []op.Operation, submit bool) op.Operation {
	schema := refreshInput(s.bound, submit)
	validate := op.InputValidator(schema)
	item := op.Operation{ID: "fabric.workflow.refresh.preview", Effect: "read", Description: "预览固定任务所需授权设备、维度和摘要，不采集。MCP 最多 64 台，多台设备覆盖整份清单时需由获授权人员在本地 CLI 重新预览。", InputSchema: schema, OutputSchema: op.ResultSchemaFor[app.WorkflowRefresh]()}
	var native op.Operation
	for _, o := range items {
		if o.ID == "fabric.collect" && o.Effect == "collect" {
			native = o
			break
		}
	}
	registry := sync.OnceValues(func() (*op.Registry, error) { return op.NewRegistry([]op.Operation{native}) })
	if submit {
		item.ID = "fabric.workflow.refresh"
		item.Effect = "collect"
		item.Description = "按已核对的摘要一次只读采集任务范围，使用已提交新批次重新核查。"
	}
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var collect app.WorkflowCollector
		if submit {
			reg, err := registry()
			if err != nil {
				return nil, err
			}
			collect = collectWorkflow(reg, s)
		}
		out, err := refreshRequest(ctx, s, args, collect)
		if err != nil {
			return nil, err
		}
		return out.Document(term.RequestID(ctx), submit, s.bound), nil
	}
	return item
}

func collectWorkflow(reg *op.Registry, s scope) app.WorkflowCollector {
	return func(ctx context.Context, selectors, dims []string) error {
		params := map[string]any{"select": selectors, "dimension": dims, "max-age": "0s"}
		if !s.bound {
			caller, _ := op.CallerFrom(ctx)
			params["environment"] = caller.Environment
		}
		doc, err := reg.Call(ctx, "fabric.collect", params, op.Grants{"collect": true})
		if err != nil {
			return err
		}
		switch doc["status"] {
		case "ok", "findings":
			return nil
		case "denied":
			return op.ErrDenied
		case "invalid":
			return op.ErrArguments
		default:
			return errors.New("fabric: incomplete workflow collection")
		}
	}
}
