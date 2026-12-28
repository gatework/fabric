package cli

import (
	"context"
	"sync"
	"time"

	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/device"
)

// Measure concurrent live reads, excluding cache hits and export work.
type activeReads struct {
	mu           sync.Mutex
	active, peak int
}

func (a *activeReads) measure(fetch fleet.Collector) fleet.Collector {
	return func(ctx context.Context, d device.Device) (fleet.Observation, error) {
		a.mu.Lock()
		a.active++
		a.peak = max(a.peak, a.active)
		a.mu.Unlock()
		defer func() {
			a.mu.Lock()
			a.active--
			a.mu.Unlock()
		}()
		return fetch(ctx, d)
	}
}

type collectionExecution struct {
	PeakParallel  int       `json:"peak_parallel"`
	First         time.Time `json:"first_observed_at,omitzero"`
	Last          time.Time `json:"last_observed_at,omitzero"`
	SampleSpanMS  int64     `json:"sample_span_ms"`
	RuntimeSpanMS int64     `json:"runtime_span_ms"`
	RuntimeSkewed bool      `json:"runtime_skewed"`
}

// Sampling includes reused observations at their original times. Only
// successful runtime probes participate in the correlation window.
func sampleExecution(results []fleet.CollectResult, peak int) collectionExecution {
	out := collectionExecution{PeakParallel: peak}
	var runtime fleet.RuntimeWindow
	for _, row := range results {
		for _, dim := range row.Receipt.Dimensions {
			for _, c := range dim.Commands {
				if c.Failure != "" || c.ObservedAt.IsZero() || !c.Digest.Valid() || !c.Source.Available() {
					continue
				}
				at := c.ObservedAt.UTC()
				if out.First.IsZero() || at.Before(out.First) {
					out.First = at
				}
				if at.After(out.Last) {
					out.Last = at
				}
				if _, known := nxos.Dimension(c.Command); known && c.Command != nxos.RunningConfig {
					runtime.Add(at)
				}
			}
		}
	}
	out.SampleSpanMS = out.Last.Sub(out.First).Milliseconds()
	out.RuntimeSpanMS = runtime.Span().Milliseconds()
	out.RuntimeSkewed = runtime.Skewed()
	return out
}
