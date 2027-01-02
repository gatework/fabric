package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/store/journal"
)

func testEnv(stdout, stderr *bytes.Buffer) env {
	return env{stdin: strings.NewReader(""), stdout: stdout, stderr: stderr, lookup: func(string) (string, bool) { return "", false }}
}

func TestHelpIsChinese(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	if code := runFixture(t, []string{"--help"}, testEnv(&out, &errb)); code != ExitOK {
		t.Fatalf("code %d %s", code, errb.String())
	}
	for _, want := range []string{"控制器", "change"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

func TestRootHelpWithConfiguredEnvironment(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	configDir := filepath.Join(e.home, ".gatework")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "fabric.yml"), []byte("environment: operator-fabric\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	help := func(args []string) string {
		t.Helper()
		out.Reset()
		diag.Reset()
		if code := run(t.Context(), args, e); code != ExitOK || diag.Len() != 0 {
			t.Fatalf("%v: code %d, stderr %q", args, code, diag.String())
		}
		return out.String()
	}
	want := help([]string{"--help"})
	if got := help([]string{}); got != want || !strings.Contains(got, "--environment") || strings.Contains(got, "operator-fabric") {
		t.Error("empty invocation must show the same unconfigured help as --help")
	}
	for dir, only := range map[string]string{e.home: ".gatework", configDir: "fabric.yml"} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || entries[0].Name() != only {
			t.Errorf("help changed %s: entries %v, err %v", dir, entries, err)
		}
	}
}

func TestHelpWithInvalidConfig(t *testing.T) {
	t.Parallel()
	config := filepath.Join(t.TempDir(), "fabric.yml")
	if err := os.WriteFile(config, []byte("unknown_field: snapshot\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	e := testEnv(&out, &errb)
	e.environ = map[string]string{"FABRIC_CONFIG": config}
	for _, args := range [][]string{{}, {"--help"}, {"backup", "--help"}, {"help", "backup"}} {
		out.Reset()
		errb.Reset()
		if code := runFixture(t, args, e); code != ExitOK || !strings.Contains(out.String(), "用法：") || errb.Len() != 0 {
			t.Errorf("%v: code %d, stdout %q, stderr %q", args, code, out.String(), errb.String())
		}
	}
	out.Reset()
	errb.Reset()
	if code := runFixture(t, []string{"backup"}, e); code != ExitError || !strings.Contains(errb.String(), "field unknown_field not found") {
		t.Fatalf("backup: code %d, stderr %q", code, errb.String())
	}
}

func TestParseCommand(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	code := runFixture(t, []string{"parse", "--json", "--file", "../../vendors/nxos/testdata/leaf.cfg"}, testEnv(&out, &errb))
	var parsed struct{ Result struct{ Hostname string } }
	if code != ExitOK || json.Unmarshal(out.Bytes(), &parsed) != nil || parsed.Result.Hostname != "DC1-LEF01" {
		t.Fatalf("code %d out %.200s err %s", code, out.String(), errb.String())
	}
}

// peerConfig swaps local and remote addresses, keeping the anycast VTEP.
func peerConfig(cfg string) string {
	return strings.NewReplacer(
		"DC1-LEF01", "DC1-LEF02",
		"198.51.100.11", "198.51.100.12", "198.51.100.12", "198.51.100.11",
		"10.0.0.11", "10.0.0.12", "10.0.0.12", "10.0.0.11",
		"10.0.1.11", "10.0.1.12",
	).Replace(cfg)
}

// snapshotDir lays out two leaves in the capture format.
func snapshotDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	cfg, err := os.ReadFile("../../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		t.Fatal(err)
	}
	for i, mgmt := range []string{"198.51.100.11", "198.51.100.12"} {
		dir := filepath.Join(root, mgmt)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		text := string(cfg)
		if i == 1 {
			text = peerConfig(text)
		}
		_ = os.WriteFile(filepath.Join(dir, "03-show-running-config.txt"), []byte(text), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "03-show-running-config.json"), []byte(`{"command":"show running-config","recorded_at":"2026-01-01T00:00:00Z"}`), 0o600)
	}
	return root
}

// snapshotWithMACs adds forwarding, physical port and vPC evidence for deployment.
func snapshotWithMACs(t *testing.T) string {
	t.Helper()
	root := snapshotDir(t)
	vpc, err := os.ReadFile("../../vendors/nxos/testdata/vpc_ready.txt")
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]string{
		"show interface brief": "Ethernet VLAN Type Mode Status Reason Speed Port\n" +
			"Eth1/3 1 eth access down Link not connected auto --\n" +
			"Eth1/20 1 eth access down Link not connected auto --\n",
		"show mac address-table":    "VLAN MAC Address Type age Secure NTFY Ports\n",
		"show cdp neighbors detail": "Device ID: mgmt\nInterface: mgmt0, Port ID (outgoing port): eth0\n",
		"show port-channel summary": "Group Port-channel Type Protocol Member Ports\n",
		"show vpc brief":            string(vpc),
	}
	for _, ip := range []string{"198.51.100.11", "198.51.100.12"} {
		for command, body := range tables {
			base := filepath.Join(root, ip, "04-"+strings.ReplaceAll(command, " ", "-"))
			if err := os.WriteFile(base+".txt", []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			metadata := `{"command":"` + command + `","recorded_at":"2026-01-01T00:00:00Z"}`
			if err := os.WriteFile(base+".json", []byte(metadata), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestPlanAndDryRunDeploy(t *testing.T) {
	t.Parallel()
	snap := snapshotWithMACs(t)
	plans := t.TempDir()
	var out, errb bytes.Buffer
	code := runFixture(t, []string{"change", "--plan", "--save-plan", "<capture>", snap, "--intent", "../../testdata/intent.yaml", "--switch", "DC1-LEF01,DC1-LEF02", "--plans", plans}, testEnv(&out, &errb))
	if code != ExitOK || !strings.Contains(out.String(), "2 台需要变更") {
		t.Fatalf("plan code %d\n%s\n%s", code, out.String(), errb.String())
	}
	dirs, _ := filepath.Glob(filepath.Join(plans, "v2", "*"))
	if len(dirs) != 1 {
		t.Fatalf("plan dirs = %v", dirs)
	}
	out.Reset()
	if code := runFixture(t, []string{"change", "--show", filepath.Base(dirs[0]), "--plans", plans}, testEnv(&out, &errb)); code != ExitOK || !strings.Contains(out.String(), "2 台") {
		t.Fatalf("dry run code %d\n%s", code, out.String())
	}
	// Showing a saved plan neither resolves an unrelated configured snapshot
	// nor changes the operation reported in the shared JSON envelope.
	settings := filepath.Join(t.TempDir(), "fabric.yml")
	if err := os.WriteFile(settings, []byte("snapshot: invalid-snapshot\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	code = run(t.Context(), []string{"change", "--show", filepath.Base(dirs[0]), "--plans", plans, "--settings", settings, "--json"}, testEnv(&out, &errb))
	var receipt struct{ Schema, Operation string }
	if code != ExitOK || json.Unmarshal(out.Bytes(), &receipt) != nil || receipt.Schema != "gatework.operation.v2" || receipt.Operation != "fabric.change.show" {
		t.Fatalf("show saved plan: exit %d, schema %q, stderr %q", code, receipt.Schema, errb.String())
	}
	// The old deployment report is available through the reviewed execution.
	ledger := t.TempDir()
	attempt, err := journal.StartAttempt(t.Context(), filepath.Join(ledger, "v2"), filepath.Base(dirs[0]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attempt.Close() })
	out.Reset()
	code = runFixture(t, []string{"change", "--show", attempt.ID, "--plans", plans, "--journal", ledger, "--format", "markdown"}, testEnv(&out, &errb))
	if code != ExitOK || !strings.Contains(out.String(), "# 变更复盘") || !strings.Contains(out.String(), "暂无复验回执") || !strings.Contains(out.String(), "业务复测未核实") || !strings.Contains(out.String(), "执行中断") || !strings.Contains(out.String(), "DC1-LEF01") {
		t.Fatalf("execution report: %d %s %s", code, out.String(), errb.String())
	}
	errb.Reset()
	if code := runFixture(t, []string{"change", "--apply", filepath.Base(dirs[0]), "--plans", plans}, testEnv(&out, &errb)); code != ExitError || !strings.Contains(errb.String(), "--confirm") {
		t.Fatalf("unconfirmed apply code %d err %s", code, errb.String())
	}
}

func TestImportAndCheckExitCodes(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	var out, errb bytes.Buffer
	if code := runFixture(t, []string{"adopt", "<capture>", snap}, testEnv(&out, &errb)); code != ExitOK {
		t.Fatalf("import code %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "schema: 2") {
		t.Errorf("import output %.200s", out.String())
	}
	out.Reset()
	code := runFixture(t, []string{"check", "<capture>", snap}, testEnv(&out, &errb))
	if code != ExitFindings && code != ExitIncomplete {
		t.Fatalf("check code %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "检查结果") {
		t.Errorf("check output %.300s", out.String())
	}
}

func TestAdoptReceiptPreservesConflicts(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	switchConfig := filepath.Join(snap, "198.51.100.12", "03-show-running-config.txt")
	raw, err := os.ReadFile(switchConfig)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("router bgp 65001"), []byte("router bgp 65002"), 1)
	if err := os.WriteFile(switchConfig, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "draft.yaml")
	var stdout, stderr bytes.Buffer
	code := runFixture(t, []string{"adopt", "<capture>", snap, "--json", "--output", output}, testEnv(&stdout, &stderr))
	if code != ExitOK && code != ExitFindings {
		t.Fatalf("adopt returned %d: %s", code, stderr.String())
	}
	var doc struct {
		Result struct {
			Path      string
			Bytes     int
			Conflicts []struct{ Subject string }
			Valid     bool
		}
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	draft, err := os.ReadFile(output)
	if err != nil || doc.Result.Path != output || doc.Result.Bytes != len(draft) || doc.Result.Valid != (code == ExitOK) {
		t.Fatalf("missing adoption receipt: %s, %v", stdout.String(), err)
	}
	for _, conflict := range doc.Result.Conflicts {
		if conflict.Subject == "fabric.asn" {
			return
		}
	}
	t.Fatalf("missing ASN conflict: %s", stdout.String())
}
