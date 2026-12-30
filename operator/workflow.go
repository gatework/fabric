package operator

import (
	"context"
	"encoding/json"
	"io"

	"github.com/gatework/fabric/internal/app"
	domain "github.com/gatework/fabric/internal/cli"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func workflowOperation(s scope) op.Operation {
	schema := app.WorkflowInput(s.bound)
	item := op.Operation{ID: "fabric.workflow", Effect: "read", Description: "按目标诊断网络状态、终端、路径、维护影响、邻接和网关。自动选择授权批次，有歧义时返回候选，缺证时只建议预览。", InputSchema: schema, OutputSchema: op.ResultSchemaFor[app.WorkflowResult]()}
	validate := op.InputValidator(schema)
	item.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(args)
		var q app.WorkflowRequest
		if err != nil || json.Unmarshal(raw, &q) != nil {
			return nil, op.ErrArguments
		}
		query := app.InsightRequest{Environment: q.Environment}
		path, err := insightPath(ctx, s, &query)
		if err != nil {
			return nil, err
		}
		q.Environment = query.Environment
		if err := q.BindBoundaries(ctx, workflowLayout()); err != nil {
			return nil, err
		}
		result, err := app.ReadWorkflow(ctx, path, q)
		if err != nil {
			return nil, err
		}
		return result.Document(term.RequestID(ctx), s.bound), nil
	}
	return item
}

// RenderWorkflow formats a projected response without reopening the database.
func RenderWorkflow(out io.Writer, doc map[string]any) error {
	var result app.WorkflowResult
	raw, err := json.Marshal(doc["result"])
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Task == "" {
		return op.ErrArguments
	}
	return domain.RenderWorkflow(out, result, true)
}
