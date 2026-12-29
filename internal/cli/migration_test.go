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

	nboot "github.com/gatework/netops/v2/bootstrap"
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

func TestManagedCollectExplicitExportKeepsPrivateBatch(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	root, export := t.TempDir(), t.TempDir()
	e.environ = map[string]string{"GATEWORK_HOME": root}
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	cmd.Flags().Bool("json", true, "")
	cmd.Flags().String("output", "", "")
	if err := cmd.Flags().Set("output", export); err != nil {
		t.Fatal(err)
	}
	d := bootstrap.Switch(netip.MustParseAddr("192.0.2.52"))
	err := collectBatch(cmd, e, []device.Device{d}, export, 1, func(context.Context, device.Device) (inventory.Observation, error) {
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: nxos.RunningConfig, Raw: "hostname leaf\n", RecordedAt: time.Now().UTC(), Identity: cache.IdentityMatched, CollectionID: "sample"}}}
		return inventory.Observation{Capture: c}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "environments", "default", "data")
	link := filepath.Join(data, "collections", "fabric", "latest")
	to, err := os.Readlink(link)
	if err != nil || filepath.Dir(to) != "batches" {
		t.Fatalf("latest %q %v", to, err)
	}
	if _, err := os.Stat(filepath.Join(data, "environment.sqlite")); err != nil {
		t.Fatal(err)
	}
	var doc struct{ Result struct{ Path string } }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || filepath.Dir(doc.Result.Path) != export {
		t.Fatalf("export %s %v", out.String(), err)
	}
	for _, dir := range []string{link, doc.Result.Path} {
		if _, err := os.Stat(filepath.Join(dir, "collection.json")); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(filepath.Join(dir, d.Mgmt.String())); err != nil {
			t.Error(err)
		}
	}
}

func TestManagedLinkedSettingsUseRequestEnvironment(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gatework.yml"), []byte("layout_version: 4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"environment.yml": "inventory: inventory.yml\ncollect: {parallel: 2}\n",
		"inventory.yml":   "devices: [{id: ac, mgmt: 192.0.2.1, platform: h3c_wireless}]\n",
		"fabric.yml":      "{}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bound := range []string{"", "lab"} {
		var out, diag bytes.Buffer
		args := []string{"settings", "show", "--environment=lab", "--json"}
		code := RunOperatorEnvironment(t.Context(), bound, args, &out, &diag)
		var doc struct{ Result struct{ Path string } }
		if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Path != filepath.Join(dir, "fabric.yml") {
			t.Fatalf("bound %q selected %q, exit %d: %s %s", bound, doc.Result.Path, code, &out, &diag)
		}
	}
	if os.Getenv("GATEWORK_ENVIRONMENT") != "" {
		t.Fatal("operation changed process environment")
	}
}

func TestManagedCollectionTrustFile(t *testing.T) {
	t.Parallel()
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	custom := filepath.Join(layout.ConfigDir(), "trusted")
	for _, tc := range []struct {
		policy, file, want string
	}{
		{"accept-new", "", filepath.Join(layout.ConfigDir(), "known_hosts")},
		{"replace", "", ""},
		{"replace", custom, custom},
		{"accept-new", t.TempDir(), ""},
	} {
		cmd := &cobra.Command{}
		var ssh bootstrap.SSH
		sshFlags(cmd, &ssh)
		ssh.HostKeyPolicy, ssh.KnownHosts = tc.policy, tc.file
		err := checkStorageFlags(cmd, layout)
		if (err == nil) != (tc.want != "") || err == nil && ssh.KnownHosts != tc.want {
			t.Fatalf("policy %q, file %q: %q, %v", tc.policy, tc.file, ssh.KnownHosts, err)
		}
	}
}
