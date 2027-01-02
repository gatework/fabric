package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/admission"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCollectionParallelSource(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		setting int
		flag    string
		limit   int
		want    int
	}{
		{"default", 0, "", 0, 8},
		{"settings", 8, "", 0, 8},
		{"flag", 50, "4", 0, 4},
		{"limit", 50, "10", 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := newRoot(env{})
			cmd, _, err := root.Find([]string{"collect"})
			if err != nil {
				t.Fatal(err)
			}
			if tc.flag != "" {
				if err := cmd.Flags().Set("parallel", tc.flag); err != nil {
					t.Fatal(err)
				}
			}
			if err := applyDefaults(operator.WithParallelLimit(t.Context(), tc.limit), cmd, bootstrap.Config{Parallel: tc.setting}); err != nil {
				t.Fatal(err)
			}
			p, err := planCollection(cmd)
			if err != nil || p.ParallelSource != tc.name || p.Parallel != tc.want {
				t.Fatalf("plan %+v %v", p, err)
			}
		})
	}
}

func TestCollectionExecutionAndRetryProof(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root := t.TempDir()
	e.environ = map[string]string{"GATEWORK_HOME": root}
	e.collectionPlan = collectionPlan{AutoDiscovery: true, Dimensions: append(fd.Dimensions(), fd.DimLLDP), Optional: nxos.RawCaptures()}
	profile := &nboot.Environment{Name: "default"}
	profile.Paths.Dir = filepath.Join(root, "environments", "default")
	policy, err := profile.ResolveCollection("fabric", 20)
	if err != nil {
		t.Fatal(err)
	}
	e.collectionPlan.Concurrency = &policy
	e.collectionPlan = e.collectionPlan.forTargets(2)
	ctx, finish, err := nboot.BeginCollection(ctx, profile, "fabric", "fabric", e.collectionPlan.Parallel)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(ctx)
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().Bool("quiet", true, "")
	devices := []device.Device{bootstrap.Switch(netip.MustParseAddr("192.0.2.11")), bootstrap.Switch(netip.MustParseAddr("192.0.2.12"))}
	for i, name := range []string{"leaf1", "leaf2"} {
		devices[i].Name = name
	}
	start := time.Now().UTC().Add(-time.Hour)
	var count atomic.Int32
	ready := make(chan struct{})
	err = collectBatch(cmd, e, devices, "", e.collectionPlan.Parallel, func(ctx context.Context, d device.Device) (fleet.Observation, error) {
		p, err := admission.Acquire(ctx)
		if err != nil {
			return fleet.Observation{}, err
		}
		defer p.Release()
		p.Ready()
		done := p.CommandSent()
		defer done()
		if count.Add(1) == 2 {
			close(ready)
		}
		select {
		case <-ready:
		case <-ctx.Done():
			return fleet.Observation{}, ctx.Err()
		}
		at := start.Add(time.Minute)
		if d.Name == "leaf2" {
			at = at.Add(5*time.Minute + time.Millisecond)
		}
		failed := nxos.RawCaptures()[1]
		code := failure.CodeTimeout
		if d.Name == "leaf2" {
			failed = nxos.Probes()[2].Command
			code = failure.CodeClosed
		}
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: nxos.RunningConfig, Raw: "hostname " + d.Name + "\ninterface Ethernet1/1\n  switchport\n", RecordedAt: start, Identity: cache.IdentityMatched, CollectionID: "cfg"},
			{Command: nxos.Probes()[1].Command, Raw: "Total entries displayed: 0\n", RecordedAt: at, Identity: cache.IdentityMatched, CollectionID: "runtime"},
			{Command: failed, Failure: code, RecordedAt: at.Add(time.Second), Identity: cache.IdentityMatched, CollectionID: "last"},
		}}
		return fleet.Observation{Capture: c}, failure.New(code, "read")
	})
	var doc struct {
		Result struct {
			ID          string `json:"collection_id"`
			Committed   bool
			Failed      int
			Devices     []fleet.CollectResult
			Execution   collectionExecution
			Concurrency struct {
				Effective    int
				Commands     int
				PeakSessions int    `json:"peak_sessions"`
				PeakCommands int    `json:"peak_commands"`
				JobID        string `json:"job_id"`
			}
		}
	}
	if err == nil || json.Unmarshal(out.Bytes(), &doc) != nil || !doc.Result.Committed || doc.Result.Failed != 2 || len(doc.Result.Devices) != 2 {
		t.Fatalf("collection exit=%v, published=%t, failed=%d", err, doc.Result.Committed, doc.Result.Failed)
	}
	if p := doc.Result.Concurrency; p.JobID == "" || p.Commands != 2 || p.PeakSessions != 2 || p.PeakCommands != 2 || p.Effective != 2 {
		t.Fatalf("collection concurrency=%+v", p)
	}
	v := doc.Result.Execution
	if v.PeakParallel != 2 || !v.RuntimeSkewed || v.RuntimeSpanMS != 300001 || v.SampleSpanMS != 360001 || !v.First.Equal(start) {
		t.Fatalf("timing %+v", v)
	}
	for i, row := range doc.Result.Devices {
		if row.Core.Succeeded != 2 || !row.Retryable || row.FailureStage != []string{"optional_vrf", "runtime"}[i] || row.OptionalVRF.Failed != 1-i || row.Core.Failed != i {
			t.Fatalf("phase %d: %+v", i, row)
		}
	}
	path := filepath.Join(root, "environments", "default", "data", "environment.sqlite")
	targets, dims, err := app.RetryCollectionTargets(environment.WithPrivateEnvironment(ctx, "default"), path, "default", doc.Result.ID)
	if err != nil || len(targets) != 2 || len(dims) != 0 {
		t.Fatalf("retry: targets=%d dims=%v err=%v", len(targets), dims, err)
	}
}
