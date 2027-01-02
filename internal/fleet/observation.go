package fleet

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// Observation carries only the evidence chosen for the requested dimensions.
type Observation struct {
	// BatchID names an immutable environment publication, not a device session.
	BatchID string
	// ObservationIDs maps each selected command to its original database
	// reference, before filtering. It never leaves the process as a map.
	ObservationIDs map[string]string
	Capture        capture.Capture
	Freshness      cache.Freshness
}

// FailedReceipt reports gaps in the collection itself, even if a later
// replay successfully decoded the selected command bodies. Individual
// dimensions still require their own coverage and freshness checks.
func FailedReceipt(r *cache.Receipt) bool {
	if r == nil || r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" {
		return true
	}
	return r.Source == cache.SourceFallback || r.Source == cache.SourceUnavailable ||
		r.IdentityConflict()
}

// DegradedReceipt also rules out unverified identities for conclusions.
// A standalone legacy read can display an unattested archived observation.
func DegradedReceipt(r *cache.Receipt) bool {
	return FailedReceipt(r) || r.Identity != "" && r.Identity != cache.IdentityMatched
}

// ReadObservation lets NetOps select the configuration first. Its answer
// determines which of the requested runtime dimensions apply to this switch.
func ReadObservation(ctx context.Context, d nd.Device, dims []evidence.Dimension, raw ops.Snapshots, dial ops.Dialer, policy cache.Policy) (Observation, error) {
	if err := ctx.Err(); err != nil {
		return Observation{}, err
	}
	// Both phases must use the same device and view. An unbound config
	// refresh would replace the bound runtime history before it can be read.
	req := ops.RefreshRequest{Devices: []nd.Device{d}, Snapshots: raw, Dialer: dial, Policy: policy, RequireIdentity: policy.Mode != cache.ModeOffline}
	probes := nxos.Probes()[:1]
	config := probes[0]
	var o Observation
	err := o.read(ctx, req, probes, nil)
	if ctx.Err() != nil {
		return o, errors.Join(ctx.Err(), err)
	}
	answer, ok := o.Capture.Answer(config.Command)
	if !ok || !nxos.UsableOutput(answer) {
		return o, err
	}
	sw := &device.Switch{}
	nxos.Observe(ctx, sw, config.Dimension, nxos.Text(ctx, answer))
	if ctx.Err() != nil {
		return o, errors.Join(ctx.Err(), err)
	}
	if sw.Config == nil {
		return o, errors.Join(err, failure.New(failure.CodeIncomplete, "fabric: configuration"))
	}
	runtime := nxos.EffectiveProbes(sw.Config, dims)[1:]
	// Topology accepts either protocol. Only the selected table contributes
	// freshness and coverage, so an absent alternative cannot fail the read.
	if dims == nil || slices.Contains(dims, device.DimLLDP) && slices.Contains(dims, device.DimCDP) {
		if dims == nil {
			runtime = nxos.EffectiveProbes(sw.Config, append(device.Dimensions(), device.DimLLDP))[1:]
		}
		preferred := neighborProtocol(ctx, req, sw.Config)
		runtime = slices.DeleteFunc(runtime, func(p nxos.Probe) bool {
			return (p.Dimension == device.DimLLDP || p.Dimension == device.DimCDP) && preferred != "" && p.Dimension != preferred
		})
	}
	if len(runtime) != 0 {
		// Only this invocation's successful, identity-bound configuration
		// can witness an empty bundle table. Never promote a fallback.
		var witness *device.Config
		if err == nil && !DegradedReceipt(o.Freshness.Receipt) && answer.Identity == cache.IdentityMatched &&
			answer.CollectionID != "" && sw.Configured() && sw.Config.MatchesIdentity(d.Name, d.Mgmt) {
			witness = sw.Config
		}
		err = errors.Join(err, o.read(ctx, req, runtime, witness))
	}
	return o, errors.Join(err, ctx.Err())
}

// Offline stores can contain a different protocol than today's feature
// configuration. Check only the requested neighbor tables via NetOps.
func neighborProtocol(ctx context.Context, req ops.RefreshRequest, cfg *device.Config) evidence.Dimension {
	if req.Policy.Mode == cache.ModeOffline {
		var historical, fresh evidence.Dimension
		for _, dim := range []evidence.Dimension{device.DimLLDP, device.DimCDP} {
			command, err := (nxos.Profile{}).Command(dim)
			if err != nil {
				continue
			}
			var candidate Observation
			readErr := candidate.read(ctx, req, []nxos.Probe{{Dimension: dim, Command: command}}, nil)
			answer, ok := candidate.Capture.Answer(command)
			if !ok || !nxos.UsableOutput(answer) {
				continue
			}
			var sw device.Switch
			nxos.Observe(ctx, &sw, dim, nxos.Text(ctx, answer))
			if !sw.Has(dim) {
				continue
			}
			if readErr == nil && len(candidate.Freshness.Stale) == 0 && !FailedReceipt(candidate.Freshness.Receipt) {
				if fresh != "" {
					return ""
				}
				fresh = dim
				continue
			}
			historical = cmp.Or(historical, dim)
		}
		if fresh != "" {
			return fresh
		}
		if historical != "" {
			return historical
		}
	}
	return nxos.DiscoveryDimension(cfg)
}

// read appends one phase's chosen command answers and the shared receipt.
// In offline mode NetOps can return the whole stored capture.
func (o *Observation) read(ctx context.Context, req ops.RefreshRequest, probes []nxos.Probe, witness *device.Config) error {
	req.Probes, req.Dimensions = probeTable(probes)
	req.Eligible = func(ctx context.Context, _ nd.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
		return reusableDimensions(ctx, c, probes, witness)
	}
	result, err := ops.Refresh(ctx, req)
	if len(result.Freshness) == 0 {
		return errors.Join(err, failure.New(failure.CodeIncomplete, "fabric: no device result"))
	}
	meta := result.Freshness[0]
	if r := meta.Receipt; r != nil && r.IdentityConflict() {
		meta.Failure, r.Failure = failure.CodeDrifted, failure.CodeDrifted
	}
	var chosen capture.Capture
	if len(result.Captures) != 0 {
		chosen = result.Captures[0]
	}
	o.Capture.Host = req.Devices[0].Mgmt
	if !chosen.Empty() {
		if o.Capture.Empty() {
			o.Capture.DeviceKey = chosen.DeviceKey
		} else if o.Capture.DeviceKey != chosen.DeviceKey {
			// Legacy offline captures can still lack an identity.
			o.Capture.DeviceKey = ""
		}
	}
	if chosen.Prompt != "" {
		o.Capture.Prompt = chosen.Prompt
	}
	for _, p := range probes {
		if answer, ok := chosen.Output(p.Command); ok {
			o.Capture.Outputs = append(o.Capture.Outputs, answer)
			if !answer.OK() && err == nil && meta.Failure == "" {
				err = failure.New(answer.Failure, "fabric: "+p.Command)
			}
			continue
		}
		if err == nil && meta.Failure == "" {
			err = failure.New(failure.CodeIncomplete, "fabric: missing "+p.Command)
		}
	}
	if meta.Failure != "" && (req.Policy.Mode != cache.ModeAuto || !completeFallback(meta)) {
		err = errors.Join(failure.New(meta.Failure, "fabric: query"), err)
	}
	o.addFreshness(meta)
	o.Freshness.Oldest = oldestAnswer(o.Capture)
	return err
}

// NetOps has already verified the cached device and logical view. Supply
// the configuration only to the runtime probe whose empty response needs
// a witness. Observe owns all syntax and semantic completeness checks.
func reusableDimensions(ctx context.Context, c capture.Capture, probes []nxos.Probe, witness *device.Config) (map[evidence.Dimension]bool, error) {
	eligible := make(map[evidence.Dimension]bool, len(probes))
	for _, p := range probes {
		answer, ok := c.Answer(p.Command)
		if !ok || !nxos.UsableOutput(answer) {
			continue
		}
		var sw device.Switch
		if p.Dimension == device.DimPortChannels && witness != nil && answer.Identity == cache.IdentityMatched && answer.CollectionID != "" {
			sw.Config = witness
			sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
		}
		nxos.Observe(ctx, &sw, p.Dimension, nxos.Text(ctx, answer))
		eligible[p.Dimension] = sw.Has(p.Dimension)
	}
	return eligible, ctx.Err()
}

// NetOps has already selected and verified these answers. A failed auto
// refresh is advisory only when every requested dimension still has an
// answer and the receipt identifies the historical evidence it used.
func completeFallback(f cache.Freshness) bool {
	r := f.Receipt
	if r == nil || r.StorageFailure != "" || f.Failure == failure.CodeStorage || f.Failure == failure.CodeDrifted || f.Failure == failure.CodeInvalid || f.Failure == failure.CodeCancelled {
		return false
	}
	var fallback bool
	for _, dim := range r.Dimensions {
		if !dim.Status.Complete() {
			return false
		}
		for _, cmd := range dim.Commands {
			fallback = fallback || cmd.Source == cache.SourceFallback
		}
	}
	return fallback
}

func (o *Observation) addFreshness(next cache.Freshness) {
	f := &o.Freshness
	f.Device = next.Device
	f.Stale = append(f.Stale, next.Stale...)
	f.Skipped = cmp.Or(next.Skipped, f.Skipped)
	f.Failure = cmp.Or(f.Failure, next.Failure)
	f.Refreshed = f.Failure == "" && (f.Refreshed || next.Refreshed)
	f.Receipt = combineReceipts(f.Receipt, next.Receipt)
	f.Attempt = combineReceipts(f.Attempt, next.Attempt)
}

// Each accumulator owns its dimensions and command slices, even when NetOps
// uses identical evidence for the selected and attempted live commands.
func combineReceipts(first, next *cache.Receipt) *cache.Receipt {
	if next == nil {
		return first
	}
	owned := next.Clone()
	if first == nil {
		return &owned
	}
	first.Dimensions = append(first.Dimensions, owned.Dimensions...)
	first.Stored = first.Stored && next.Stored
	first.Snapshot = append(first.Snapshot, owned.Snapshot...)
	first.Identity = cache.ObservationIdentity(first.Dimensions)
	first.BatchStored = first.BatchStored && next.BatchStored
	first.Failure = cmp.Or(first.Failure, next.Failure)
	first.CloseFailure = cmp.Or(first.CloseFailure, next.CloseFailure)
	first.StorageFailure = cmp.Or(first.StorageFailure, next.StorageFailure)
	first.Source = cache.MergeSource(first.Source, next.Source)
	return first
}

func probeTable(probes []nxos.Probe) (ops.ProbeTable, []evidence.Dimension) {
	table := make(ops.ProbeTable, len(probes))
	dims := make([]evidence.Dimension, 0, len(probes))
	for _, p := range probes {
		table[p.Dimension] = p.Command
		dims = append(dims, p.Dimension)
	}
	return table, dims
}

func oldestAnswer(c capture.Capture) time.Time {
	var at time.Time
	for _, o := range c.Outputs {
		if !nxos.UsableOutput(o) {
			continue
		}
		if o.RecordedAt.IsZero() {
			return time.Time{}
		}
		if at.IsZero() || o.RecordedAt.Before(at) {
			at = o.RecordedAt
		}
	}
	return at
}

// RuntimeWindow tracks the observation span across runtime tables.
// Configuration has its own freshness policy.
type RuntimeWindow struct{ first, last time.Time }

// Add records a successful command clock.
func (w *RuntimeWindow) Add(at time.Time) {
	if at.IsZero() {
		return
	}
	if w.first.IsZero() || at.Before(w.first) {
		w.first = at
	}
	if at.After(w.last) {
		w.last = at
	}
}

// Span returns the interval between the first and last observed samples.
func (w *RuntimeWindow) Span() time.Duration { return w.last.Sub(w.first) }

// Skewed reports whether the observations exceed the correlation window.
func (w *RuntimeWindow) Skewed() bool { return w.Span() > 5*time.Minute }

// RuntimeSkewed compares sampling times, never publication time. Configuration has a separate TTL.
func (f *Fleet) RuntimeSkewed() bool {
	var window RuntimeWindow
	for _, m := range f.Freshness {
		if m.Receipt == nil {
			continue
		}
		for _, d := range m.Receipt.Dimensions {
			if d.Dimension == device.DimConfig {
				continue
			}
			for _, c := range d.Commands {
				if c.Failure == "" {
					window.Add(c.ObservedAt)
				}
			}
		}
	}
	return window.Skewed()
}
