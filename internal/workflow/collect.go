package workflow

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/snapshot"
)

// Collector reads the original command receipts for one device.
type Collector func(context.Context, device.Device) (capture.Capture, error)

// CollectResult is one switch's collection outcome.
type CollectResult struct {
	Mgmt     string `json:"mgmt"`
	Commands int    `json:"commands"`
	Error    string `json:"error,omitempty"`
}

// Collect writes this attempt's receipts to a new batch directory. Each
// device is published atomically, including any failed or partial responses.
func Collect(ctx context.Context, targets []device.Device, root string, workers int, fetch Collector) ([]CollectResult, error) {
	report, err := batch.Run(ctx, targets, batch.Options[int]{Workers: workers, Task: func(ctx context.Context, d device.Device) (int, error) {
		c, err := fetch(ctx, d)
		if !c.Empty() {
			// Publish bytes already received, including the response that was interrupted.
			persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if writeErr := snapshot.WriteDir(persist, filepath.Join(root, d.Mgmt.String()), c); writeErr != nil {
				return 0, errors.Join(err, writeErr)
			}
		}
		return len(c.Outputs), err
	}})
	results := make([]CollectResult, 0, len(report.Results))
	for _, r := range report.Results {
		row := CollectResult{Mgmt: r.Device.Mgmt.String(), Commands: r.Value}
		if r.State != batch.StateSucceeded {
			row.Error = string(r.State)
			if len(r.Codes) > 0 {
				row.Error = string(r.Codes[0])
			}
		}
		results = append(results, row)
	}
	return results, err
}
