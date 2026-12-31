package operator

import (
	"context"

	"github.com/gatework/fabric/internal/app"
)

// FirstHopRequest pins a gateway inspection to a historical Fabric batch.
type FirstHopRequest = app.FirstHopRequest

// FirstHopRow separates configured SVI addresses from interface and VNI samples.
type FirstHopRow = app.FirstHopRow

// FirstHopReport contains local addresses and evidence gaps, never live reachability.
type FirstHopReport = app.FirstHopReport

// InspectFirstHop reads private evidence for a linked suite caller. The
// caller must authorize the identifying fields before publishing its results.
func InspectFirstHop(ctx context.Context, req FirstHopRequest) (FirstHopReport, error) {
	return app.InspectFirstHop(ctx, req)
}

// LearningGroup contains scoped, timestamped learning evidence, not reachability.
type LearningGroup = app.LearningGroup
