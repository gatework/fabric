package operator

import (
	"context"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/patrol"
)

// ReadPatrol projects the same read-only inspection as the module entrypoint.
func ReadPatrol(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	return app.ReadPatrol(ctx, q)
}
