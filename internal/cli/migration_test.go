package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/internal/app"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/fabric/internal/bootstrap"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestPlanTTLAndExpiryBoundary(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	for _, ttl := range []time.Duration{-time.Second, 0, time.Minute} {
		f := recordFlags{requester: "unit", ttl: ttl}
		rec, err := f.record(env{}, now)
		if ttl <= 0 {
			if err == nil {
				t.Errorf("accepted ttl %v", ttl)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := governance.Gate(rec, governance.Risk{}, governance.GateOptions{Now: now.Add(ttl - time.Nanosecond)}); err != nil {
			t.Error(err)
		}
		if _, err := governance.Gate(rec, governance.Risk{}, governance.GateOptions{Now: now.Add(ttl)}); !errors.Is(err, governance.ErrExpired) {
			t.Errorf("at expiry: %v", err)
		}
	}
}

func TestStatusMissingDeviceCannotPassMachineGate(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	for _, flags := range [][]string{{"--json"}, {"--fail-on", "critical"}} {
		args := append([]string{"status", "<capture>", snap, "--intent", testIntent, "--region", "dc1", "-v"}, flags...)
		code, out, diag := runCLI(t, args...)
		if code != ExitIncomplete || !strings.Contains(out, "DC1-BDR01") || flags[0] == "--json" && !json.Valid([]byte(out)) {
			t.Fatalf("%v: exit %d %s %s", flags, code, out, diag)
		}
	}
}

type closedProgress struct{}

func (closedProgress) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestCollectionSurvivesProgressFailureWithoutClaimingCurrentMerge(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	e.stderr = closedProgress{}
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	d := bootstrap.Switch(netip.MustParseAddr("192.0.2.41"))
	err := collectBatch(cmd, e, []device.Device{d}, t.TempDir(), 1, func(context.Context, device.Device) (inventory.Observation, error) {
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname leaf\n", RecordedAt: time.Now().UTC(), Identity: cache.IdentityMatched, CollectionID: "live-collection"}}}
		meta := cache.Receipt{Device: d, Snapshot: cache.MergeReport{{Command: nxos.RunningConfig, Outcome: cache.MergeSuperseded}}}
		return inventory.Observation{Capture: c, Freshness: cache.Freshness{Attempt: &meta}}, nil
	})
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("progress failure: %v", err)
	}
	var doc struct {
		Result struct {
			CollectionID string `json:"collection_id"`
			Path         string
			Receipts     []cache.Receipt
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.CollectionID == "" || len(doc.Result.Receipts) != 1 {
		t.Fatalf("publication receipt: %v %s", err, &out)
	}
	r := doc.Result.Receipts[0]
	if r.Identity != cache.IdentityMatched || !r.BatchStored || r.Stored || len(r.Snapshot) != 1 || r.Snapshot[0].Outcome != cache.MergeSuperseded {
		t.Fatalf("inaccurate storage outcomes: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(doc.Result.Path, "collection.json")); err != nil {
		t.Error(err)
	}
	if _, _, err := (app.StoredMember{}).MergeReport(t.Context(), capture.Capture{}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("mutable collection: %v", err)
	}
}

func TestLinkedApplyStopsBeforePlanOrCredentialAccess(t *testing.T) {
	t.Parallel()
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	for _, e := range []env{{linked: true}, {operatorNetwork: "lab"}} {
		if err := (&changeOptions{}).apply(cmd, e); err == nil || !strings.Contains(err.Error(), "本地 CLI") {
			t.Fatalf("linked write: %v", err)
		}
	}
}

func TestInvalidRollbackStillNamesTheOperation(t *testing.T) {
	t.Parallel()
	code, out, diag := runCLI(t, "change", "--plan", "--rollback-from", "invalid", "--switch", "192.0.2.47", "--json")
	var doc struct{ Operation string }
	if code == ExitOK || json.Unmarshal([]byte(out), &doc) != nil || doc.Operation != "fabric.change.rollback_plan" {
		t.Fatalf("exit %d %s %s", code, out, diag)
	}
}
