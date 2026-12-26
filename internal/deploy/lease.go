package deploy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lease"

	"github.com/gatework/fabric/internal/rollout"
)

var errLeaseLost = errors.New("workflow: wave lost its device lease")

// runLeasedWave retains exclusive ownership until the last worker has exited.
// Release and final receipts use a separate bounded context after cancellation.
func runLeasedWave(ctx context.Context, req Request, wave rollout.Wave) ([]SwitchResult, error) {
	if req.Leases == nil {
		return runWave(ctx, req, wave), nil
	}
	set, refused, acquireErr := leaseWave(ctx, req, wave)
	if refused != nil {
		return refused, acquireErr
	}
	waveCtx, stop := context.WithCancelCause(ctx)
	deadline := firstExpiry(set)
	if !time.Now().Before(deadline) {
		stop(errLeaseLost)
	}
	expiry := time.AfterFunc(time.Until(deadline), func() { stop(errLeaseLost) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		renewWave(waveCtx, stop, expiry, req.Leases, &set, req.LeaseTTL)
	}()
	results := runWave(waveCtx, req, wave)
	stop(nil)
	<-done // the renewer is the only owner that updates lease receipts

	var err error
	if cause := context.Cause(waveCtx); errors.Is(cause, errLeaseLost) {
		persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
		err = failure.Wrap(failure.CodeUnconfirmed, "wave lease", errors.Join(cause, recordLeaseLoss(persist, req, results)))
		cancel()
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), apply.DefaultPersistTimeout)
	defer cancel()
	if releaseErr := req.Leases.Release(cleanup, set); releaseErr != nil {
		err = errors.Join(err, failure.Wrap(failure.CodeStorage, "release wave leases", releaseErr))
	}
	return results, err
}

// Renew at one third of the remaining term. The independent expiry timer
// also cancels the device work when the lease store blocks during renewal.
func renewWave(ctx context.Context, stop context.CancelCauseFunc, expiry *time.Timer, manager *lease.Manager, set *lease.Set, ttl time.Duration) {
	defer expiry.Stop()
	for ctx.Err() == nil {
		deadline := firstExpiry(*set)
		remaining := time.Until(deadline)
		if remaining <= 0 {
			stop(errLeaseLost)
			return
		}
		next := time.NewTimer(remaining / 3)
		select {
		case <-ctx.Done():
			next.Stop()
			return
		case <-next.C:
		}
		if !time.Now().Before(deadline) {
			stop(errLeaseLost)
			return
		}
		err := manager.Renew(ctx, set, ttl)
		live := expiry.Stop() && time.Now().Before(deadline)
		if err != nil {
			stop(fmt.Errorf("%w: %w", errLeaseLost, err))
			return
		}
		if !live {
			stop(errLeaseLost)
			return
		}
		expiry.Reset(time.Until(firstExpiry(*set)))
	}
}

func firstExpiry(set lease.Set) time.Time {
	return slices.MinFunc(set.Leases, func(a, b lease.Lease) int { return a.Expires.Compare(b.Expires) }).Expires
}

func recordLeaseLoss(ctx context.Context, req Request, results []SwitchResult) error {
	var errs []error
	for i := range results {
		r := &results[i]
		r.Detail = errLeaseLost.Error()
		if r.Record == nil || !r.Record.Sent() {
			r.Outcome = OutcomeFailed
			continue
		}
		r.Outcome = OutcomeUncertain
		rec := r.Record
		if rec.Status != apply.StatusUncertain {
			rec.Status, rec.Failure, rec.Stage = apply.StatusUncertain, failure.CodeUnconfirmed, stageLease
		}
		it := req.itemsByName[r.Switch]
		rec.Unconfirmed = false
		if err := req.Journal.Execution(it.Plan.Meta().ID, it.Plan.Target().ID).Write(ctx, *rec); err != nil {
			rec.Unconfirmed = true
			errs = append(errs, fmt.Errorf("persist lease loss for %s: %w", r.Switch, err))
		}
	}
	return errors.Join(errs...)
}

// leaseWave leases the wave's switches. On a conflict it returns the
// wave's results, every switch failed, and nothing is contacted.
func leaseWave(ctx context.Context, req Request, w rollout.Wave) (lease.Set, []SwitchResult, error) {
	var keys []string
	for _, m := range w.Switches {
		if it, ok := req.itemsByName[m.Name]; ok {
			keys = append(keys, lease.Key(ItemDevice(it)))
			if it.PeerMgmt != "" {
				keys = append(keys, it.PeerMgmt)
			}
		}
	}
	set, err := req.Leases.Acquire(ctx, keys, req.Holder, req.LeaseTTL)
	if err == nil {
		return set, nil, nil
	}
	detail := "lease: " + failure.Primary(err).String()
	if held, ok := errors.AsType[*lease.HeldError](err); ok {
		detail = "租约冲突：" + held.Lease.Device + " 被 " + held.Lease.Holder.String() + " 占用至 " + held.Lease.Expires.Local().Format(time.DateTime)
	}
	out := make([]SwitchResult, 0, len(w.Switches))
	for _, m := range w.Switches {
		r := SwitchResult{Switch: m.Name, Wave: w.Index, Outcome: OutcomeFailed, Detail: detail}
		if it, ok := req.itemsByName[m.Name]; ok {
			r.Mgmt = it.Mgmt
		}
		out = append(out, r)
	}
	if onlyConflict(err) {
		return lease.Set{}, out, nil
	}
	return lease.Set{}, out, failure.Wrap(failure.CodeStorage, "acquire leases", err)
}

// A failed partial acquisition joins any cleanup failure to the conflict.
// A conflict alone is expected contention. A cleanup failure stops the wave.
func onlyConflict(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts := joined.Unwrap()
		return len(parts) == 1 && onlyConflict(parts[0])
	}
	if next := errors.Unwrap(err); next != nil {
		return onlyConflict(next)
	}
	return errors.Is(err, lease.ErrHeld)
}
