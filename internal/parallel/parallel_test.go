package parallel_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/gatework/fabric/internal/parallel"
)

func TestMapKeepsOrder(t *testing.T) {
	t.Parallel()
	in := make([]int, 500)
	for i := range in {
		in[i] = i
	}
	out, errs := parallel.Map(t.Context(), 7, in, func(_ context.Context, v int) (int, error) { return v * v, nil })
	for i, v := range out {
		if v != i*i || errs[i] != nil {
			t.Fatalf("out[%d] = %d %v", i, v, errs[i])
		}
	}
}

func TestMapStopsOnCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, errs := parallel.Map(ctx, 2, []int{1, 2, 3}, func(context.Context, int) (int, error) { return 0, nil })
	for _, err := range errs {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestMapCancellationWhileWorkerBusy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		resume := make(chan struct{})
		complete := make(chan []error)
		var calls int
		go func() {
			_, errs := parallel.Map(ctx, 1, []int{1, 2, 3}, func(context.Context, int) (int, error) {
				calls++
				<-resume
				return 0, nil
			})
			complete <- errs
		}()
		synctest.Wait()
		cancel()
		close(resume)
		errs := <-complete
		if calls != 1 || errs[0] != nil || !errors.Is(errs[1], context.Canceled) || !errors.Is(errs[2], context.Canceled) {
			t.Fatalf("started %d items and returned %v", calls, errs)
		}
	})
}

func TestPanicIsIsolatedToOneInput(t *testing.T) {
	t.Parallel()
	out, errs := parallel.Map(t.Context(), 1, []int{0, 1}, func(_ context.Context, i int) (int, error) {
		if i == 0 {
			panic("private device response")
		}
		return i, nil
	})
	if errs[0] == nil || errs[0].Error() != "fabric: internal worker failure" || errs[1] != nil || out[1] != 1 {
		t.Fatalf("unexpected worker report %v %v", out, errs)
	}
}
