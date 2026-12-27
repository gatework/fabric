package bootstrap

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/failure"
)

func TestCloseQueryOnCancelledPanic(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var calls int
	obs := fleet.Observation{Freshness: cache.Freshness{Receipt: &cache.Receipt{}, Attempt: &cache.Receipt{}}}
	err := ctx.Err()
	closeErr := failure.New(failure.CodeClosed, "test")
	closeSession := func(context.Context) error {
		calls++
		return closeErr
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("swallowed parser failure")
			}
		}()
		defer closeQuery(ctx, closeSession, &obs, &err)
		panic("parser failure")
	}()
	if calls != 1 || !errors.Is(err, closeErr) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cleanup %d: %v", calls, err)
	}
	for _, r := range []*cache.Receipt{obs.Freshness.Receipt, obs.Freshness.Attempt} {
		if r.CloseFailure != failure.CodeClosed || r.Failure != r.CloseFailure {
			t.Fatalf("receipt: %+v", r)
		}
	}
}
