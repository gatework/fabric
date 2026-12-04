package workflow

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"
)

// Collector reads the original command receipts for one device.
type Collector func(context.Context, device.Device) (capture.Capture, error)

// CommandFailure identifies the failed response without disclosing its body.
type CommandFailure struct {
	Command string       `json:"command"`
	Code    failure.Code `json:"code"`
}

// CollectResult is one switch's collection outcome.
type CollectResult struct {
	Receipt   cache.Receipt    `json:"-"`
	Mgmt      string           `json:"mgmt"`
	Commands  int              `json:"commands"`
	Succeeded int              `json:"succeeded"`
	Rejected  int              `json:"rejected"`
	Failures  []CommandFailure `json:"failures,omitempty"`
	Error     string           `json:"error,omitempty"`
}

// Collect writes this attempt's receipts to a new batch directory. Each
// device is published atomically, including any failed or partial responses.
func Collect(ctx context.Context, targets []device.Device, root string, workers int, events batch.Events[CollectResult], reusable map[netip.Addr]capture.Capture, fetch Collector) ([]CollectResult, error) {
	report, err := batch.Run(ctx, targets, batch.Options[CollectResult]{Workers: workers, Events: events, Task: func(ctx context.Context, d device.Device) (CollectResult, error) {
		c, ok := reusable[d.Mgmt]
		var err error
		source := cache.SourceReused
		if !ok {
			c, err = fetch(ctx, d)
			source = cache.SourceCollected
		}
		if !c.Empty() {
			key := cache.DeviceKey(d, d.Labels["view"])
			if c.Host != d.Mgmt || c.DeviceKey != "" && c.DeviceKey != key {
				return CollectResult{}, failure.New(failure.CodeDrifted, "fabric: collection identity")
			}
			c.DeviceKey = key
			// Publish bytes already received, including the response that was interrupted.
			persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if writeErr := snapshot.WriteDir(persist, filepath.Join(root, d.Mgmt.String()), c); writeErr != nil {
				return CollectResult{}, errors.Join(failure.Wrap(failure.CodeStorage, "fabric: collection export", writeErr), err)
			}
		}
		row := CollectResult{Commands: len(c.Outputs)}
		commands := make([]string, 0, len(c.Outputs))
		for _, o := range c.Outputs {
			commands = append(commands, o.Command)
			if o.OK() {
				row.Succeeded++
				continue
			}
			if o.Failure == failure.CodeRejected {
				row.Rejected++
			}
			row.Failures = append(row.Failures, CommandFailure{Command: o.Command, Code: o.Failure})
		}
		if !c.Empty() {
			// The fabric plan is conditional on the observed configuration.
			// Attest the commands this session actually ran, including optional VRF reads.
			const dim evidence.Dimension = "commands"
			row.Receipt = ops.Receipt(d, ops.CommandSet{dim: commands}, []evidence.Dimension{dim}, c, source, err)
			row.Receipt.Stored = true
		}
		return row, err
	}})
	results := make([]CollectResult, 0, len(report.Results))
	for _, r := range report.Results {
		row := r.Value
		row.Mgmt = r.Device.Mgmt.String()
		if !row.Receipt.Stored {
			row.Receipt = cache.Receipt{Device: r.Device, Source: cache.SourceUnavailable, Failure: failure.Primary(r.Err)}
		}
		if r.State != batch.StateSucceeded {
			row.Error = string(r.State)
			if len(r.Codes) > 0 {
				row.Error = string(r.Codes[0])
				row.Receipt.Failure = r.Codes[0]
			}
		}
		results = append(results, row)
	}
	return results, err
}
