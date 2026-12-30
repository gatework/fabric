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

func insightRoutes() []atomicRoute {
	routes := app.InsightRoutes()
	out := make([]atomicRoute, len(routes))
	for i, r := range routes {
		out[i] = atomicRoute{r.Action, r.Description}
	}
	return out
}

// IsAtomic identifies the directly callable Fabric operations. Permission
// projection still takes place independently for every caller.
func IsAtomic(id string) bool {
	if id == "fabric.refresh.one" || id == "fabric.workflow" || id == "fabric.workflow.refresh" || id == "fabric.workflow.refresh.preview" {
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
	standard, task := op.ResultSchemaFor[app.EvidencePage](), op.ResultSchemaFor[app.TaskPage]()
	receipts := op.ResultSchemaFor[app.ReceiptPage]()
	for _, route := range routes {
		output := standard
		if app.IsTask(route.action) {
			output = task
		} else if route.action == "route.receipts" {
			output = receipts
		}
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
			path, err := insightPathFor(ctx, s, &q, route.action)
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
	return insightPathFor(ctx, s, q, "")
}

func workflowLayout() bootstrap.Env {
	home, _ := os.UserHomeDir()
	return bootstrap.Env{App: "fabric", Home: home, Environ: bootstrap.Environ(os.Environ())}
}

func insightPathFor(ctx context.Context, s scope, q *app.InsightRequest, action string) (string, error) {
	layout := workflowLayout()
	var err error
	if s.bound {
		q.Environment = cmp.Or(s.environment, "default")
	} else {
		q.Environment, _, _, err = layout.ApplicationEnvironment(ctx, q.Environment)
		if err != nil {
			return "", err
		}
	}
	if err := q.BindRoutePolicy(ctx, layout, action); err != nil {
		return "", err
	}
	return environment.Path(layout.DatabaseTarget(q.Environment), q.Environment)
}
