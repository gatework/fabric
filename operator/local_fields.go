package operator

import (
	"context"
	"os"

	"github.com/gatework/fabric/internal/app"
	ncli "github.com/gatework/netops/v2/cli"
	op "github.com/gatework/netops/v2/operator"
)

// WithLocalFields applies an explicit local CLI field selection. A managed
// or personal MCP caller already has an identity and may not replace it.
func WithLocalFields(ctx context.Context, environment string, fields []string) (context.Context, error) {
	if _, ok := op.CallerFrom(ctx); ok || op.DeviceAuthorization(ctx) != nil {
		return nil, op.ErrDenied
	}
	grants := make(map[string]bool, len(fields))
	for _, field := range fields {
		if !op.IsIdentityField(field) {
			return nil, ncli.WithIssue(ncli.ErrUsage, "allow-field", "invalid_value")
		}
		grants[field] = true
	}
	q := app.InsightRequest{Environment: environment}
	path, err := insightPath(ctx, scope{}, &q)
	if err != nil {
		return nil, err
	}
	key := os.Getenv("GATEWORK_IDENTITY_KEY_FILE")
	if key == "" {
		key = path + ".identity-key"
	}
	caller, err := app.LocalCaller(q.Environment, key, grants)
	if err != nil {
		return nil, err
	}
	return op.WithCaller(ctx, caller), nil
}
