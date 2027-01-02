package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	fd "github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

func retryFixture(t *testing.T) (env, localRetry, string, []device.Device) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "environments", "default", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"environment.yml": "inventory: inventory.yml\n",
		"inventory.yml":   "devices:\n  - {id: d1, name: leaf1, mgmt: 192.0.2.1, platform: cisco_nxos}\n  - {id: d2, name: leaf2, mgmt: 192.0.2.2, platform: cisco_nxos}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := testEnv(&bytes.Buffer{}, &bytes.Buffer{})
	e.environ = map[string]string{"GATEWORK_HOME": root}
	e.collectionPlan = collectionPlan{Dimensions: []evidence.Dimension{fd.DimConfig, nxos.Probes()[1].Dimension}}
	layout := bootstrap.Env{App: "fabric", Environ: e.environ}
	profile, err := layout.ReadEnvironment(t.Context(), "default", "")
	if err != nil || profile == nil {
		t.Fatalf("environment: %v", err)
	}
	inv, err := inventory.ReadFile(t.Context(), profile.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	path, err := environment.Path(layout.DatabaseTarget(profile.Name), profile.Name)
	if err != nil {
		t.Fatal(err)
	}
	j := localRetry{db: path, dir: filepath.Join(filepath.Dir(path), "fabric-retries"), profile: profile}
	id := publishRetryFixture(t, "", e, inv.All(), true)
	return e, j, id, inv.All()
}

func publishRetryFixture(t *testing.T, parent string, e env, ds []device.Device, fail bool) string {
	t.Helper()
	ctx := t.Context()
	if parent != "" {
		ctx = app.WithCollectionRetry(ctx, parent, "winner")
	}
	ctx, committed := evidence.TrackCollection(ctx, "fabric")
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(ctx)
	cmd.SetOut(&bytes.Buffer{})
	cmd.Flags().Bool("quiet", true, "")
	cmd.Flags().Duration("max-age", 0, "")
	at := time.Now().UTC().Add(-time.Hour)
	if fail {
		at = at.Add(-time.Minute)
	}
	err := collectBatch(cmd, e, ds, "", 1, func(_ context.Context, d device.Device) (fleet.Observation, error) {
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: nxos.RunningConfig, Raw: "hostname " + d.Name + "\ninterface Ethernet1/1\n  switchport\n", Identity: cache.IdentityMatched, RecordedAt: at, CollectionID: "cfg"},
			{Command: nxos.Probes()[1].Command, Raw: "Device ID:peer\nInterface: Ethernet1/1, Port ID (outgoing port): Ethernet1/20\n", Identity: cache.IdentityMatched, RecordedAt: at.Add(time.Second), CollectionID: "runtime"},
		}}
		if fail {
			c.Outputs[1].Failure = failure.CodeClosed
			c.Outputs[1].Raw = ""
			return fleet.Observation{Capture: c}, failure.New(failure.CodeClosed, "read")
		}
		return fleet.Observation{Capture: c}, nil
	})
	if committed() == "" || (err != nil) != fail {
		t.Fatalf("publish fail=%t: %v", fail, err)
	}
	return committed()
}

func TestRetryPreviewAndCancellation(t *testing.T) {
	t.Parallel()
	e, job, source, _ := retryFixture(t)
	var out, diag bytes.Buffer
	e.stdout, e.stderr = &out, &diag
	if code := run(t.Context(), []string{"collect", "retry-preview", "--environment", "default", "--collection-id", source, "--json"}, e); code != 0 {
		t.Fatalf("preview exit %d: %s %s", code, &out, &diag)
	}
	var reply struct{ Result retryTicket }
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	p := reply.Result
	if p.Targets != 2 || p.Parallel != 1 || p.Optional || p.Digest == "" || len(p.Dimensions) != 2 || p.Expires.Before(time.Now().Add(9*time.Minute)) {
		t.Fatalf("preview %+v", p)
	}
	if _, err := job.control(t.Context(), e, "submit", "", p.ID, "wrong"); err == nil {
		t.Fatal("accepted wrong digest")
	}
	denied := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(_ string, d device.Device) bool { return d.ID == "d1" })
	if _, err := job.control(denied, e, "submit", "", p.ID, p.Digest); err == nil {
		t.Fatal("skipped authorization of second device")
	}
	for _, action := range []string{"cancel", "status"} {
		r, err := job.control(t.Context(), e, action, "", p.ID, "")
		if err != nil || r.State != "cancelled" {
			t.Fatalf("%s %s %v", action, r.State, err)
		}
	}
	if _, err := job.control(t.Context(), e, "submit", "", p.ID, p.Digest); !errors.Is(err, app.ErrRetryUnavailable) {
		t.Fatalf("cancelled: %v", err)
	}
	out.Reset()
	diag.Reset()
	code := run(t.Context(), []string{"collect", "retry-submit", "--environment", "default", "--preview-id", p.ID, "--digest", p.Digest, "--json"}, e)
	if code != ExitIncomplete || !bytes.Contains(out.Bytes(), []byte(`"retry_cancelled"`)) {
		t.Fatal(code, &out, &diag)
	}
	if _, _, err := app.RetryCollectionTargets(t.Context(), job.db, "default", source); err != nil {
		t.Fatal("cancelled preview consumed the original scope", err)
	}
}

func TestRetryExactlyOnceAndReview(t *testing.T) {
	t.Parallel()
	e, job, source, targets := retryFixture(t)
	ctx := t.Context()
	var won atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := app.ClaimCollectionRetry(ctx, job.db, "default", source, "winner")
			if err == nil {
				won.Add(1)
			} else if !errors.Is(err, app.ErrRetryUnavailable) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("dispatch count %d", won.Load())
	}
	child := publishRetryFixture(t, source, e, targets, false)
	ticket := retryTicket{Environment: "default", Collection: child, Targets: len(targets), Dimensions: []string{"configuration", "cdp"}}
	if err := job.confirm(ctx, &ticket, targets); err != nil || ticket.Completed != 2 || ticket.Unconfirmed != 0 || ticket.Failed != 0 {
		t.Fatalf("confirmation %+v %v", ticket, err)
	}
	for _, id := range []string{source, child} {
		if _, _, err := app.RetryCollectionTargets(ctx, job.db, "default", id); !errors.Is(err, app.ErrRetryUnavailable) {
			t.Fatalf("chain %v", err)
		}
	}
	ctx = operator.WithCaller(ctx, operator.Caller{Environment: "default", Key: bytes.Repeat([]byte{1}, 32), Managed: true})
	ctx = (operator.Operation{}).WithDeviceAuthorization(ctx, func(_ string, _ device.Device) bool { return true })
	q := app.InsightRequest{Environment: "default", Collection: source, Limit: 1}
	p, err := app.ReadInsight(ctx, job.db, "collection.quality", q)
	if err != nil || p.Quality == nil || p.Quality.Interrupted != 2 || p.NextCursor == "" || len(p.Quality.Members) != 1 {
		t.Fatalf("quality %+v %v %v", p.Quality, p.Gaps, err)
	}
	q.Collection, q.Previous = child, source
	p, err = app.ReadInsight(ctx, job.db, "retry.review", q)
	if err != nil || p.Quality == nil || p.Quality.Recovered != 2 || p.Quality.Lineage != "verified" || len(p.Findings) != 0 {
		t.Fatalf("review %+v %v %v", p.Quality, p.Gaps, err)
	}
	q.Cursor = p.NextCursor
	partial := (operator.Operation{}).WithDeviceAuthorization(ctx, func(_ string, d device.Device) bool { return d.ID == "d1" })
	if _, err := app.ReadInsight(partial, job.db, "retry.review", q); !errors.Is(err, operator.ErrArguments) {
		t.Fatalf("cross-scope cursor: %v", err)
	}
	q.Cursor = ""
	p, err = app.ReadInsight(partial, job.db, "retry.review", q)
	if err != nil || p.Quality == nil || p.Quality.Total != 1 || p.Quality.Recovered != 1 {
		t.Fatalf("filtered review %+v %v", p.Quality, err)
	}
}
