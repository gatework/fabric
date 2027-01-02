package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric/internal/bootstrap"
)

func TestApplyDefaults(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	root := newRoot(env{stdin: strings.NewReader(""), stdout: &out, stderr: &out, lookup: func(string) (string, bool) { return "", false }})
	cfg := bootstrap.Config{Parallel: 3, Intent: "/i.yaml", Snapshot: "/snap", BackupSnapshot: "/backups", Plans: "/plans", Journal: "/journal", Snapshots: "/snaps"}

	tests := []struct{ cmd, flag, want string }{
		{"check", "intent", "/i.yaml"},
		{"check", "snapshot", "/snap"},
		{"backup", "snapshot", "/backups"},
		{"template", "snapshot", "/backups"},
		{"assign", "output", "/plans"},
		{"change", "plans", "/plans"},
		{"change", "journal", "/journal"},
		{"collect", "output", "/snaps"},
		{"collect", "parallel", "3"},
		{"adopt", "output", "-"},
	}
	for _, tt := range tests {
		c, _, err := root.Find([]string{tt.cmd})
		if err != nil {
			t.Fatal(err)
		}
		if err := applyDefaults(t.Context(), c, cfg); err != nil {
			t.Fatal(err)
		}
		if got := c.Flag(tt.flag).Value.String(); got != tt.want {
			t.Errorf("%s --%s = %q, want %q", tt.cmd, tt.flag, got, tt.want)
		}
	}
}

func TestBackupRequiresBackupSnapshot(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	root := newRoot(env{stdout: &out, stderr: &out})
	backup, _, _ := root.Find([]string{"backup"})
	if err := applyDefaults(t.Context(), backup, bootstrap.Config{Snapshot: "/snap"}); err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"backup"})
	err := root.ExecuteContext(t.Context())
	if err == nil || !strings.Contains(err.Error(), `required flag(s) "snapshot" not set`) {
		t.Fatalf("backup without backup_snapshot: %v", err)
	}
}

func TestBackupSnapshotConfigAndFlag(t *testing.T) {
	t.Parallel()
	snapshot := snapshotDir(t)
	config := filepath.Join(t.TempDir(), "fabric.yml")
	var out, errb bytes.Buffer
	e := testEnv(&out, &errb)
	e.environ = map[string]string{"FABRIC_CONFIG": config}
	for _, explicit := range []bool{false, true} {
		ref := importCaptureFixture(t, &e, snapshot)
		configured := ref
		args := []string{"backup", "--json"}
		if explicit {
			configured = filepath.Join(t.TempDir(), "missing-backup")
			args = append(args, "--snapshot", ref)
		}
		body := fmt.Sprintf("snapshot: /unused\nbackup_snapshot: %q\n", configured)
		if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errb.Reset()
		code := run(t.Context(), args, e)
		if code == ExitError || !strings.Contains(out.String(), "DC1-LEF01") || errb.Len() != 0 {
			t.Errorf("explicit flag %v: code %d, stdout %.200q, stderr %q", explicit, code, out.String(), errb.String())
		}
	}
}

func TestCapacityUsesConfiguredSnapshotInEnvironment(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	e := testEnv(&out, &errb)
	id := importCaptureFixture(t, &e, snapshotDir(t))
	delete(e.environ, "GATEWORK_ENVIRONMENT")
	settings := filepath.Join(t.TempDir(), "fabric.yml")
	if err := os.WriteFile(settings, []byte("environment: fixture\nsnapshot: "+id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{}, {"--environment", "fixture"}, {"--snapshot", id}} {
		out.Reset()
		errb.Reset()
		code := run(t.Context(), append([]string{"capacity", "--settings", settings, "--offline", "--json"}, args...), e)
		if code != ExitIncomplete || !strings.Contains(out.String(), "DC1-LEF01") || !strings.Contains(out.String(), "capacity_incomplete") {
			t.Fatalf("configured snapshot with %v: exit %d, stderr %q", args, code, errb.String())
		}
	}
	profile := filepath.Join(e.home, ".gatework", "environments", "other.yml")
	if err := os.WriteFile(profile, []byte("inventory: fixture-devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	code := run(t.Context(), []string{"capacity", "--environment", "other", "--settings", settings, "--offline", "--json"}, e)
	if code == ExitOK || strings.Contains(out.String(), "DC1-LEF01") {
		t.Fatalf("foreign snapshot returned by other environment: exit %d", code)
	}

}

func TestEnvironmentQueryUsesSelectedDimensionsAndSource(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	e := testEnv(&out, &errb)
	e.home = t.TempDir()
	dir := filepath.Join(e.home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings := filepath.Join(e.home, "fabric.yml")
	write(settings, "environment: lab\n")
	write(filepath.Join(dir, "lab.yml"), "inventory: devices.yml\nenv_file: missing-credentials\nconfig_ttl: 1h\nruntime_ttl: 1h\n")
	write(filepath.Join(dir, "devices.yml"), "devices: [{id: leaf, mgmt: 127.0.0.1, platform: cisco_nxos}]\n")
	d := nd.Device{ID: "leaf", Mgmt: netip.MustParseAddr("127.0.0.1"), Platform: "cisco_nxos"}
	e.environ = map[string]string{"FABRIC_CONFIG": settings, "GATEWORK_DATA_HOME": t.TempDir()}
	raw, err := snapshot.OpenDevice(filepath.Join(e.environ["GATEWORK_DATA_HOME"], "v2", "environments", "lab", "cache"), d)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, d.Labels["view"]), Outputs: []capture.Output{
		{Command: "show running-config", Raw: "hostname lab", RecordedAt: at},
		{Command: "show interface brief", Raw: "Ethernet VLAN Type Mode Status Reason Speed Port\n", RecordedAt: at.Add(time.Second)},
		{Command: "show mac address-table", Raw: "VLAN MAC Address Type age Secure NTFY Ports\n", RecordedAt: at.Add(time.Second)},
		{Command: "show port-channel summary", Raw: "Group Port-channel Type Protocol Member Ports\n", RecordedAt: at.Add(time.Second)},
		{Command: "show cdp neighbors detail", Raw: "Device ID:peer\nInterface: Ethernet1/10, Port ID (outgoing port): Ethernet1/20\n", RecordedAt: at.Add(time.Second)},
		{Command: "show lldp neighbors detail", Raw: "Chassis id: 0011.2233.4455\nLocal Port id: Eth1/49\nPort id: Eth1/1\nSystem Name: spine.example.net\nTotal entries displayed: 1\n", RecordedAt: at.Add(time.Second)},
		{Command: "show ip ospf neighbors", RecordedAt: at.Add(-24 * time.Hour)},
	}}
	if err := raw.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	// A damaged unrequested body must not invalidate this query's evidence.
	corrupt := func(pattern string) {
		t.Helper()
		body, err := filepath.Glob(filepath.Join(raw.Root(), d.Mgmt.String(), pattern))
		if err != nil || len(body) != 1 {
			t.Fatal("missing test command", err)
		}
		write(body[0], "damaged")
	}
	corrupt("*show-ip-ospf-neighbors.txt")
	invoke := func(args ...string) int {
		t.Helper()
		out.Reset()
		errb.Reset()
		return run(t.Context(), args, e)
	}
	if code := invoke("topology", "--offline"); code != ExitIncomplete || !strings.Contains(out.String(), "LLDP 实测") || !strings.Contains(out.String(), "Eth1/49") || strings.Contains(out.String(), "Eth1/10") {
		t.Fatalf("offline LLDP preference: %d %s %s", code, out.String(), errb.String())
	}
	if code := invoke("peers", "--offline", "--protocol", "lldp", "--json"); code == ExitError || !strings.Contains(out.String(), `"protocol":"lldp"`) || strings.Contains(out.String(), "Ethernet1/10") {
		t.Fatalf("lldp peers: %d %s %s", code, &out, &errb)
	}
	// Prefer a fresh complete table over an expired LLDP sample.
	for i := range c.Outputs {
		if c.Outputs[i].Command == "show lldp neighbors detail" {
			c.Outputs[i].RecordedAt = at.Add(-2 * time.Hour)
		}
	}
	if err := raw.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if code := invoke("topology", "--offline"); code != ExitIncomplete || !strings.Contains(out.String(), "CDP 实测") || strings.Contains(out.String(), "Eth1/49") {
		t.Fatalf("stale LLDP displaced fresh CDP: %d %s %s", code, &out, &errb)
	}
	corrupt("*show-ip-ospf-neighbors.txt")
	for _, args := range [][]string{{"capacity", "--json"}, {"capacity", "--offline", "--json"}, {"capacity", "--environment", "lab", "--json"}} {
		if args[1] == "--environment" {
			e.environ["GATEWORK_ENVIRONMENT"] = "other"
		}
		if code := invoke(args...); code != ExitOK {
			t.Fatalf("%v: code %d: %s", args, code, errb.String())
		}
		var doc struct{ Freshness []cache.Freshness }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Freshness) != 1 {
			t.Fatal("missing query freshness", err)
		}
		f := doc.Freshness[0]
		if f.Failure != "" || f.Refreshed || !f.Oldest.Equal(at) || len(f.Stale) != 0 || f.Receipt == nil || len(f.Receipt.Dimensions) != 5 {
			t.Fatalf("unexpected freshness %+v, dimensions %+v", f, f.Receipt)
		}
	}
	if code := invoke("capacity", "--offline"); code != ExitError {
		t.Fatalf("environment variable precedence: %d", code)
	}
	if code := invoke("capacity", "--no-settings", "--snapshot", importCaptureFixture(t, &e, snapshotDir(t)), "--json"); code != ExitIncomplete {
		t.Fatalf("explicit snapshot: %d", code)
	}
	e.environ["GATEWORK_ENVIRONMENT"] = "lab"
	for _, args := range [][]string{
		{"capacity", "--environment", "lab", "--snapshot", "unused"},
		{"topology", "--live", "--offline"},
		{"port", "free", "--select", "label:"},
		{"backup", "--live"}, {"plan", "--live"}, {"adopt", "--environment", "lab"},
	} {
		if code := invoke(args...); code != 2 {
			t.Errorf("%v: expected usage 2, got %d", args, code)
		}
	}

	corrupt("*show-interface-brief.txt")
	if code := invoke("capacity", "--environment", "lab", "--offline", "--json"); code != ExitIncomplete {
		t.Fatalf("corrupt requested evidence: %d", code)
	}
	var damaged struct{ Freshness []cache.Freshness }
	if err := json.Unmarshal(out.Bytes(), &damaged); err != nil || len(damaged.Freshness) != 1 || damaged.Freshness[0].Failure != failure.CodeStorage {
		t.Fatal("requested integrity failure not reported")
	}

	// An inventory replacement at the same address must not inherit its old view.
	write(filepath.Join(dir, "devices.yml"), "devices: [{id: leaf, mgmt: 127.0.0.1, platform: cisco_nxos, labels: {view: other}}]\n")
	if code := invoke("capacity", "--offline", "--environment", "lab", "--json"); code != ExitIncomplete {
		t.Fatalf("other view: %d", code)
	}
	var empty struct{ Freshness []cache.Freshness }
	if err := json.Unmarshal(out.Bytes(), &empty); err != nil || len(empty.Freshness) != 1 || !empty.Freshness[0].Oldest.IsZero() {
		t.Fatal("other view supplied old evidence")
	}
}

func TestReadOnlyFleetFlags(t *testing.T) {
	root := newRoot(env{})
	for _, path := range []string{"status", "check", "capacity", "locate", "topology", "path", "impact", "switch show", "port free"} {
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil {
			t.Fatal(err)
		}
		for _, flag := range []string{"environment", "live", "offline", "select"} {
			if cmd.Flags().Lookup(flag) == nil {
				t.Errorf("%s lacks --%s", path, flag)
			}
		}
		if cmd.Flags().Lookup("intent") == nil {
			t.Fatalf("missing intent flag on %s", path)
		}
		required := cmd.Flags().Lookup("intent").Annotations[cobra.BashCompOneRequiredFlag]
		if path == "topology" && len(required) != 0 {
			t.Error("CDP observations should not require an intent")
		}
		if slices.Contains([]string{"impact", "port free"}, path) && len(required) == 0 {
			t.Errorf("%s lost required intent", path)
		}
	}
}

func TestInvalidDefaultDoesNotSatisfyRequiredFlag(t *testing.T) {
	t.Parallel()
	root := &cobra.Command{Use: "fabric"}
	root.Flags().Int("snapshot", 0, "")
	if err := root.MarkFlagRequired("snapshot"); err != nil {
		t.Fatal(err)
	}
	if err := applyDefaults(t.Context(), root, bootstrap.Config{Snapshot: "invalid"}); err == nil || !strings.Contains(err.Error(), "--snapshot") {
		t.Fatalf("invalid default: %v", err)
	}
	if err := root.ValidateRequiredFlags(); err == nil {
		t.Fatal("invalid default satisfied required flag")
	}
}
