package operator

import (
	"context"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/assess"
)

// CompareOutcomes checks fixed evaluations and their recovery history in one
// private read. It requires full source access and never writes a risk scan.
func CompareOutcomes(ctx context.Context, path, env, before, after, beforeEval, afterEval string) ([]assess.Transition, error) {
	return app.CompareOutcomes(ctx, path, env, before, after, beforeEval, afterEval)
}
