package operator

import (
	"context"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/store/environment"
)

// CollectionComplete applies the same pinned-receipt checks as local retry jobs.
func CollectionComplete(ctx context.Context, m environment.VerifiedMember, dimensions []string) bool {
	return app.CollectionComplete(ctx, m, dimensions)
}
