package fleet

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/fabric/vendors/nxos"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Collector reads the original command receipts for one device.
type Collector func(context.Context, device.Device) (Observation, error)

// CommandFailure identifies the failed response without disclosing its body.
type CommandFailure struct {
	Command string       `json:"command"`
	Code    failure.Code `json:"code"`
}

// CommandCounts counts actual commands, not skipped conditional probes.
// The parser reports coverage independently of transport success.
type CommandCounts struct {
	Attempted int `json:"attempted"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
}

// CollectResult is one switch's collection outcome.
type CollectResult struct {
	Core         CommandCounts    `json:"core"`
	OptionalVRF  CommandCounts    `json:"optional_vrf"`
	FailureStage string           `json:"failure_stage,omitempty"`
	Retryable    bool             `json:"retryable"`
	Receipt      cache.Receipt    `json:"-"`
	Mgmt         string           `json:"mgmt"`
	Commands     int              `json:"commands"`
	Succeeded    int              `json:"succeeded"`
	Rejected     int              `json:"rejected"`
	Failures     []CommandFailure `json:"failures,omitempty"`
	Error        string           `json:"error,omitempty"`
}

// ReusableCapture retains the actual device attempt independently of the
// time when the output is republished.
type ReusableCapture struct {
	capture.Capture
	LastAttempt time.Time
}

// Collect writes this attempt's receipts to a new batch directory. Each
// device is published atomically, including any failed or partial responses.
func Collect(ctx context.Context, targets []device.Device, root, environment string, workers int, events batch.Events[CollectResult], reusable map[netip.Addr]ReusableCapture, fetch Collector) ([]CollectResult, error) {
	report, err := batch.Run(ctx, targets, batch.Options[CollectResult]{Workers: workers, Events: events, Task: func(ctx context.Context, d device.Device) (CollectResult, error) {
		reuse, ok := reusable[d.Mgmt]
		c := reuse.Capture
		started := reuse.LastAttempt
		var err error
		var meta *cache.Receipt
		source := cache.SourceReused
		if !ok {
			var o Observation
			started = time.Now().UTC()
			o, err = fetch(ctx, d)
			c, meta = o.Capture, o.Freshness.Attempt
			if meta == nil {
				meta = o.Freshness.Receipt
			}
			if meta != nil && meta.DeviceKey() != cache.DeviceKey(d, d.Labels["view"]) {
				return CollectResult{}, failure.New(failure.CodeDrifted, "fabric: receipt identity")
			}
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
			done := batch.Persisting(ctx)
			writeErr := snapshot.WriteExport(persist, filepath.Join(root, d.Mgmt.String()), environment, d, c)
			done()
			if writeErr != nil {
				return CollectResult{}, errors.Join(failure.Wrap(failure.CodeStorage, "fabric: collection export", writeErr), err)
			}
		}
		row := collectionResult(d, c, source, meta, err)
		if meta != nil && !meta.LastAttempt.IsZero() {
			started = meta.LastAttempt
		}
		row.Receipt.LastAttempt = started
		return row, err
	}})
	results := make([]CollectResult, 0, len(report.Results))
	for _, r := range report.Results {
		row := r.Value
		row.Mgmt = r.Device.Mgmt.String()
		if row.Receipt.Device.ID == "" {
			row.Receipt = cache.Receipt{Device: r.Device, Source: cache.SourceUnavailable, Failure: failure.Primary(r.Err)}
		}
		if r.State != batch.StateSucceeded {
			row.Error = string(r.State)
			if len(r.Codes) > 0 {
				row.Error = string(r.Codes[0])
				row.Receipt.Failure = r.Codes[0]
			}
		}
		row.FailureStage = row.failureStage()
		results = append(results, row)
	}
	return results, err
}

func collectionResult(d device.Device, c capture.Capture, source cache.Source, meta *cache.Receipt, err error) CollectResult {
	row := CollectResult{Commands: len(c.Outputs)}
	commands := make([]string, 0, len(c.Outputs))
	for _, o := range c.Outputs {
		commands = append(commands, o.Command)
		group := &row.Core
		if slices.Contains(nxos.RawCaptures(), o.Command) {
			group = &row.OptionalVRF
		}
		group.Attempted++
		if o.OK() {
			group.Succeeded++
			row.Succeeded++
			continue
		}
		group.Failed++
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
	} else {
		row.Receipt = cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.Primary(err)}
	}
	// Exporting a batch never implies that its commands won a merge.
	if meta != nil {
		row.Receipt.Snapshot = slices.Clone(meta.Snapshot)
		row.Receipt.Stored = meta.Stored && meta.Snapshot.Stored() && slices.EqualFunc(meta.Snapshot, c.Outputs, func(m cache.CommandMerge, o capture.Output) bool { return m.Command == o.Command })
		row.Receipt.CloseFailure = meta.CloseFailure
		row.Receipt.StorageFailure = meta.StorageFailure
	}
	return row
}

// failureStage describes where the attempt stopped. Rejections that did
// not stop the session remain visible in the per-phase command counters.
func (r CollectResult) failureStage() string {
	switch {
	case r.Receipt.StorageFailure != "" || r.Receipt.Failure == failure.CodeStorage:
		return "storage"
	case r.Receipt.CloseFailure != "":
		return "close"
	case r.Receipt.IdentityConflict():
		return "identity"
	case r.Error == "":
		return ""
	}
	for _, f := range r.Failures {
		if f.Code != r.Receipt.Failure {
			continue
		}
		switch {
		case f.Command == nxos.RunningConfig:
			return "configuration"
		case slices.Contains(nxos.RawCaptures(), f.Command):
			return "optional_vrf"
		default:
			return "runtime"
		}
	}
	if r.Commands == 0 {
		return "before_commands"
	}
	return "collection"
}
