package operator

import (
	"context"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/device"
)

// RetryCollectionTargets resolves eligible historical identities and the exact
// original dimension selection. Nil dimensions request the full default plan,
// including optional probes. Authorize every historical and live device.
func RetryCollectionTargets(ctx context.Context, database, environment, collectionID string) ([]device.Device, []string, error) {
	return app.RetryCollectionTargets(ctx, database, environment, collectionID)
}

// RetryParallel returns the maximum worker count for an unclaimed retry.
func RetryParallel(ctx context.Context, database, environment, source string) (int, error) {
	workers, _, err := app.RetrySettings(ctx, database, environment, source)
	return workers, err
}

// ClaimCollectionRetry reserves one explicit dispatch for an authorized job.
func ClaimCollectionRetry(ctx context.Context, database, environment, source, jobID string) error {
	return app.ClaimCollectionRetry(ctx, database, environment, source, jobID)
}

// WithCollectionRetry associates each committed child batch with its parent.
func WithCollectionRetry(ctx context.Context, source, jobID string) context.Context {
	return app.WithCollectionRetry(ctx, source, jobID)
}
