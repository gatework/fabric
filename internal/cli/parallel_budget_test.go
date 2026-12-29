package cli

import (
	"net/netip"
	"testing"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/operator"
)

func TestLinkedCollectionParallelBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		setting    int
		flag, want string
	}{
		{24, "", "8"}, {24, "4", "4"}, {3, "8", "3"}, {2, "", "2"}, {0, "8", "8"}, {0, "0", "0"},
	} {
		root := newRoot(env{linked: true, operatorNetwork: "lab"})
		cmd, _, err := root.Find([]string{"collect"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := operator.WithParallelLimit(t.Context(), 8)
		if tc.flag != "" {
			if err := cmd.Flags().Set("parallel", tc.flag); err != nil {
				t.Fatal(err)
			}
		}
		if err := applyDefaults(ctx, cmd, bootstrap.Config{Parallel: tc.setting}); err != nil {
			t.Fatal(err)
		}
		if got := cmd.Flag("parallel").Value.String(); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestCommandLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, command, flag, service string
		linked                       bool
		slots                        int
	}{
		{name: "configured", command: "collect", slots: 24},
		{name: "explicit", command: "collect", flag: "50", slots: 50},
		{name: "service", command: "collect", flag: "50", service: "1", slots: 4},
		{name: "linked", command: "collect", flag: "50", linked: true},
		{name: "change", command: "change", slots: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := env{linked: tc.linked, environ: map[string]string{"GATEWORK_SERVICE_LIMITS": tc.service}}
			ctx, err := processLimits(t.Context(), []string{tc.command}, &e)
			if err != nil {
				t.Fatal(err)
			}
			cmd, _, err := newRoot(e).Find([]string{tc.command})
			if err != nil {
				t.Fatal(err)
			}
			cmd.SetContext(ctx)
			if tc.flag != "" {
				if err := cmd.Flags().Set("parallel", tc.flag); err != nil {
					t.Fatal(err)
				}
			}
			if err := applyDefaults(cmd.Context(), cmd, bootstrap.Config{Parallel: 24}); err != nil {
				t.Fatal(err)
			}
			if tc.command == "collect" {
				if err := cmd.PreRunE(cmd, nil); err != nil {
					t.Fatal(err)
				}
			}
			b := budget.FromContext(cmd.Context())
			if tc.linked {
				if b != nil {
					t.Fatal("linked operation installed a foreground budget")
				}
				return
			}
			if b == nil {
				t.Fatal("missing local budget")
			}
			// These are admission tokens only. The test never dials a switch.
			host := netip.MustParseAddr("192.0.2.2")
			for i := range tc.slots {
				_, release, err := b.TryAcquire(ctx, host, 64<<20)
				if err != nil {
					t.Fatalf("slot %d of %d: %v", i+1, tc.slots, err)
				}
				t.Cleanup(release)
			}
			if _, release, err := b.TryAcquire(ctx, host, 64<<20); err == nil {
				release()
				t.Fatalf("more than %d slots admitted", tc.slots)
			}
		})
	}
}
