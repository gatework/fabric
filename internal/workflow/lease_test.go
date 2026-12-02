package workflow_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/lease"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/governance"
	"github.com/gatework/fabric/internal/workflow"
)

type leaseStore struct {
	mu     sync.Mutex
	leases map[string]lease.Lease
	renew  func(context.Context) error
}

func (s *leaseStore) Get(_ context.Context, key string) (lease.Lease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[key]
	return l, ok, nil
}

func (s *leaseStore) Update(ctx context.Context, key string, update func(lease.Lease, bool) (lease.Lease, bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, found := s.leases[key]
	next, keep, err := update(old, found)
	if err != nil {
		return err
	}
	if keep && found && next.Token == old.Token && next.Expires.After(old.Expires) && s.renew != nil {
		if err := s.renew(ctx); err != nil {
			return err
		}
	}
	if keep {
		s.leases[key] = next
	} else {
		delete(s.leases, key)
	}
	return nil
}

// Interrupt one device with a command outstanding while its wave holds the lease.
type pausedWrite struct {
	*fakeSwitch
	entered chan struct{}
	resume  chan struct{}
}

func (s *pausedWrite) Apply(ctx context.Context, run func(context.Context, apply.Session[*device.Config]) error) (error, error) {
	return run(ctx, s), nil
}

func (s *pausedWrite) Write(ctx context.Context, cmd change.Command) error {
	if err := s.fakeSwitch.Write(ctx, cmd); err != nil {
		return err
	}
	if len(s.written) == 1 {
		close(s.entered)
		select {
		case <-s.resume:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestWaveRetainsLeaseUntilLastCommand(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	for _, state := range []string{"healthy", "renewal failure", "renewal timeout"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			fakes := switches(t, b)
			synctest.Test(t, func(t *testing.T) {
				const ttl = 90 * time.Millisecond
				st := &leaseStore{leases: map[string]lease.Lease{}}
				switch state {
				case "renewal failure":
					st.renew = func(context.Context) error { return errors.New("lease store unavailable") }
				case "renewal timeout":
					st.renew = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
				}
				m := lease.NewManager(st, nil)
				j := &memJournal{}
				it, _ := b.Item(b.Waves[0].Switches[0].Name)
				target := workflow.ItemDevice(it)
				pause := &pausedWrite{fakeSwitch: fakes[target.Mgmt], entered: make(chan struct{}), resume: make(chan struct{})}
				repC := make(chan workflow.DeployReport, 1)
				go func() {
					repC <- workflow.Deploy(t.Context(), workflow.DeployRequest{Bundle: b, Journal: j,
						Dial: func(addr netip.Addr) workflow.Switch {
							if addr == target.Mgmt {
								return pause
							}
							return fakes[addr]
						},
						Leases: m, LeaseTTL: ttl, Holder: lease.Holder{Tool: "fabric", Actor: "alice"},
						Gate: governance.GateOptions{AckRisk: true},
					})
				}()
				<-pause.entered
				keys := []string{lease.Key(target)}
				if state == "healthy" {
					time.Sleep(4 * ttl)
					_, err := m.Acquire(t.Context(), keys, lease.Holder{Tool: "other"}, ttl)
					if !errors.Is(err, lease.ErrHeld) {
						t.Fatalf("concurrent writer acquired live lease: %v", err)
					}
					close(pause.resume)
				}
				rep := <-repC
				if state == "healthy" {
					if !rep.OK() {
						t.Fatalf("renewed wave: %+v", rep)
					}
				} else {
					if len(rep.Results) != 2 || rep.StoppedAt != 1 || rep.Results[0].Outcome != workflow.OutcomeUncertain || rep.Results[1].Outcome != workflow.OutcomeSkipped || len(pause.written) != 1 {
						t.Fatalf("lost exclusivity during write: %+v", rep)
					}
					last := j.records[len(j.records)-1]
					if !last.Sent() || last.Status != apply.StatusUncertain || last.Unconfirmed {
						t.Fatalf("lost partial journal: %+v", last)
					}
				}
				if _, present, err := st.Get(t.Context(), keys[0]); err != nil || present {
					t.Fatalf("lease was not released: present=%v error=%v", present, err)
				}
			})
		})
	}
}
