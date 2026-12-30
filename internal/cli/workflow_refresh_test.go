package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/spf13/cobra"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
)

func TestWorkflowRefreshCLIAndMockPublication(t *testing.T) {
	t.Parallel()
	e, job, source, devices := retryFixture(t)
	key := filepath.Join(t.TempDir(), "identity")
	if err := os.WriteFile(key, bytes.Repeat([]byte{2}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	e.stdout, e.stderr = &out, &diag
	checks := 0
	// This guard is unconditional, before a provider can open a session.
	ctx := collection.WithTargetGuard(t.Context(), func([]device.Device) error { checks++; return errors.New("offline guard") })
	invoke := func(args ...string) int {
		t.Helper()
		out.Reset()
		diag.Reset()
		return run(ctx, append([]string{"workflow-refresh", "--environment", "default", "--identity-key-file", key, "--json"}, args...), e)
	}
	if code := invoke("gateway", "--collection-id", source); code != ExitOK {
		t.Fatalf("preview code=%d %s %s", code, &out, &diag)
	}
	var doc struct{ Result app.WorkflowRefresh }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	p := doc.Result
	if p.TargetCount != len(devices) || p.Source != source || p.ContextRef == "" || p.Digest == "" {
		t.Fatal("preview", p)
	}
	for _, args := range [][]string{
		{"--context-ref", p.ContextRef, "--digest", p.Digest},
		{"--context-ref", p.ContextRef, "--submit"},
		{"--context-ref", p.ContextRef, "--submit", "--digest", "wrong"},
		{"--context-ref", p.ContextRef, "--limit", "5"},
		{"--context-ref", p.ContextRef, "--region", "x"},
		{"gateway"},
	} {
		if code := invoke(args...); code == ExitOK || checks != 0 {
			t.Fatalf("invalid args %v dispatched %d code %d", args, checks, code)
		}
	}
	if code := invoke("--context-ref", p.ContextRef, "--submit", "--digest", p.Digest); code == ExitOK || checks != 1 {
		t.Fatalf("guard count=%d code %d %s %s", checks, code, &out, &diag)
	}
	caller, err := app.LocalCaller("default", key, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../vendors/nxos/testdata/interfaces.txt")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(ctx context.Context, selectors, dims []string) error {
		if len(selectors) != 2 || !slices.Equal(dims, []string{"configuration", "interfaces", "nve_vnis"}) {
			t.Fatal("scope", selectors, dims)
		}
		cmd := &cobra.Command{Use: "collect"}
		cmd.SetContext(ctx)
		cmd.SetOut(&bytes.Buffer{})
		cmd.Flags().Bool("quiet", true, "")
		cmd.Flags().Duration("max-age", 0, "")
		e.collectionPlan = collectionPlan{Dimensions: []evidence.Dimension{fd.DimConfig, fd.DimInterfaces, fd.DimNVEVNIs}}
		command, err := (nxos.Profile{}).Command(fd.DimInterfaces)
		if err != nil {
			return err
		}
		return collectBatch(cmd, e, devices, "", 1, func(_ context.Context, d device.Device) (fleet.Observation, error) { //nolint:contextcheck // Cobra passes the guarded context through cmd.SetContext(ctx) above.
			c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
				{Command: nxos.RunningConfig, Raw: "hostname " + d.Name + "\ninterface Ethernet1/1\n  switchport\n", Identity: cache.IdentityMatched, RecordedAt: time.Now().UTC(), CollectionID: "config"},
				{Command: command, Raw: string(raw), Identity: cache.IdentityMatched, RecordedAt: time.Now().UTC(), CollectionID: "runtime"},
			}}
			return fleet.Observation{Capture: c}, nil
		})
	}
	q := app.WorkflowRequest{Environment: "default", ContextRef: p.ContextRef}
	res, err := app.RefreshWorkflow(op.WithCaller(t.Context(), caller), job.db, nboot.Env{App: "fabric", Environ: e.environ}, q, p.Digest, collect)
	if err != nil || res.Workflow == nil || res.Collection == "" || res.Collection == source || res.Workflow.Collection != res.Collection || res.Workflow.Verification.Previous != source || res.Workflow.Scope.Devices != 2 {
		t.Fatalf("mock result %+v %v", res, err)
	}
}
