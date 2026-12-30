package app

import (
	"context"
	"errors"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
)

// LoadBoundaries opens the same change index as the linked operators.
func LoadBoundaries(ctx context.Context, layout nboot.Env, name string) (environment.Boundaries, error) {
	layout.App = "fabric"
	return environment.ReadBoundaries(ctx, layout.ChangeRoot(name))
}

// BindBoundaries captures the change index for this invocation only.
// Always use the resolved environment, including on continuation and recheck.
func (q *WorkflowRequest) BindBoundaries(ctx context.Context, layout nboot.Env) error {
	if q.Environment == "" {
		return errors.New("fabric: missing workflow environment")
	}
	layout.App = "fabric"
	q.changeRoot = layout.ChangeRoot(q.Environment)
	b, err := environment.ReadBoundaries(ctx, q.changeRoot)
	q.boundaries = b
	return err
}

// RecordChange marks a pending write set or seals just the specified attempt.
func RecordChange(ctx context.Context, layout nboot.Env, name, attempt string, devices []device.Device, end time.Time, affected map[string]bool) error {
	if name == "" {
		return errors.New("fabric: missing change binding")
	}
	layout.App = "fabric"
	return environment.RecordChangeBoundary(ctx, layout.ChangeRoot(name), attempt, devices, end, affected)
}
