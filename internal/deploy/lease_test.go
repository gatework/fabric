package deploy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/governance"
)

type leaseStore struct {
	mu      sync.Mutex
	leases  map[string]lease.Lease
	renew   func(context.Context) error
	release func(key string) error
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
		if s.release != nil {
			if err := s.release(key); err != nil {
				return err
			}
		}
		delete(s.leases, key)
	}
	return nil
}

func TestFinalWaveReportAndIndependentVerification(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		interrupted bool
		code        failure.Code
	}{
		{name: "legacy success"},
		{name: "cancelled after last wave", interrupted: true},
		{name: "release failure", code: failure.CodeStorage},
		{name: "both", interrupted: true, code: failure.CodeStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := bundle(t)
			fakes := switches(t, b)
			dial := func(addr netip.Addr) deploy.Switch { return fakes[addr] }
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			a, err := journal.StartAttempt(t.Context(), st.Root(), b.ID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			last, _ := b.Item(b.Waves[len(b.Waves)-1].Switches[0].Name)
			leases := &leaseStore{leases: map[string]lease.Lease{}, release: func(key string) error {
				if key == last.Mgmt && fakes[last.Plan.Target().Mgmt].changed {
					if tc.interrupted {
						cancel()
					}
					if tc.code != "" {
						return errors.New("private lease detail")
					}
				}
				return nil
			}}
			rep := deploy.Deploy(ctx, deploy.Request{
				Bundle: b, Attempt: a.ID, Dial: dial, Journal: a, Gate: governance.GateOptions{AckRisk: true},
				Leases: lease.NewManager(leases, nil), Holder: lease.Holder{Tool: "fabric"},
				Checkpointed: func(ctx context.Context, cp deploy.CheckpointReceipt) error {
					_, err := st.WriteJSON(ctx, deploy.CheckpointPath(st.Root(), a.ID, cp.Mgmt), cp)
					return err
				},
			})
			wantOK := !tc.interrupted && tc.code == ""
			if rep.OK() != wantOK || rep.Interrupted != tc.interrupted || rep.ExecutionFailure != tc.code || len(rep.Denied) != 0 {
				t.Fatalf("deployment classification: %+v", rep)
			}
			body, err := json.Marshal(rep)
			if err != nil || bytes.Contains(body, []byte("private lease detail")) ||
				bytes.Contains(body, []byte("execution_failure")) != (tc.code != "") {
				t.Fatalf("report JSON: %s, %v", body, err)
			}
			if _, err := st.WriteJSON(t.Context(), deploy.ReportPath(st.Root(), a.ID), rep); err != nil {
				t.Fatal(err)
			}
			got, err := deploy.ReadReport(t.Context(), st.Root(), a, b)
			if err != nil || got.ExecutionFailure != tc.code || got.OK() != wantOK {
				t.Fatalf("persisted report: %+v, %v", got, err)
			}
			if proofs, ok := deploy.Verify(t.Context(), st.Root(), b, got, a, dial); !ok || got.OK() != wantOK {
				t.Fatalf("fresh verification: %+v", proofs)
			}
			got.Results[0].Record = nil
			if _, ok := deploy.Verify(t.Context(), st.Root(), b, got, a, dial); ok {
				t.Fatal("missing evidence accepted")
			}
			noDial := func(netip.Addr) deploy.Switch { t.Fatal("denied deployment opened a switch"); return nil }
			rep.Interrupted = true
			rep.Denied = []string{"authorization refused"}
			if _, ok := deploy.Verify(t.Context(), st.Root(), b, rep, a, noDial); ok {
				t.Fatal("authorization refusal ignored")
			}
			rep.Denied = nil
			rep.Decision = governance.Decision{Refusals: []string{"gate refused"}}
			if _, ok := deploy.Verify(t.Context(), st.Root(), b, rep, a, noDial); ok {
				t.Fatal("gate refusal ignored")
			}
		})
	}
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
				target := deploy.ItemDevice(it)
				pause := &pausedWrite{fakeSwitch: fakes[target.Mgmt], entered: make(chan struct{}), resume: make(chan struct{})}
				repC := make(chan deploy.Report, 1)
				go func() {
					repC <- deploy.Deploy(t.Context(), deploy.Request{Bundle: b, Journal: j,
						Dial: func(addr netip.Addr) deploy.Switch {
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
					for _, key := range []string{keys[0], it.PeerMgmt} {
						_, err := m.Acquire(t.Context(), []string{key}, lease.Holder{Tool: "other"}, ttl)
						if !errors.Is(err, lease.ErrHeld) {
							t.Fatalf("concurrent writer acquired live lease on %s: %v", key, err)
						}
					}
					close(pause.resume)
				}
				rep := <-repC
				if state == "healthy" {
					if !rep.OK() {
						t.Fatalf("renewed wave: %+v", rep)
					}
				} else {
					if len(rep.Results) != 2 || rep.StoppedAt != 1 || rep.Results[0].Outcome != deploy.OutcomeUncertain || rep.Results[1].Outcome != deploy.OutcomeSkipped || len(pause.written) != 1 {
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
