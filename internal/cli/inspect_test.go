package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/status"
	"github.com/gatework/fabric/internal/synth"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
)

const testIntent = "../../testdata/intent.yaml"

func TestVNIStatusShowsExtraDownOutsideConfiguredRatio(t *testing.T) {
	t.Parallel()
	r := status.Ratio{Known: true, Up: 2509, Total: 2510, Down: 1, OutsideConfigDown: 1}
	if got := ratio(r); got != "2509/2510 (缺 0, Down 1) (配置外 Down 1)" {
		t.Fatalf("configured denominator or additional Down lost: %s", got)
	}
	if got := ratio(status.Ratio{UnclassifiedDown: 1}); got != "? (配置未知 Down 1)" {
		t.Fatalf("incomplete configuration misclassified: %s", got)
	}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runFixture(t, args, testEnv(&out, &errb))
	return code, out.String(), errb.String()
}

func TestSwitchShow(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	code, out, errb := runCLI(t, "switch", "show", "DC1-LEF01", "<capture>", snap, "--intent", testIntent)
	if code != ExitOK {
		t.Fatalf("code %d\n%s\n%s", code, out, errb)
	}
	if strings.Contains(out, " · fabric ") || strings.Contains(out, "MAC_OR_IP") {
		t.Errorf("unusable follow-up: %s", out)
	}
	for _, want := range []string{"DC1-LEF01", "健康：", "发现", "下一步：fabric topology --switch DC1-LEF01"} {
		if !strings.Contains(out, want) {
			t.Errorf("switch show lacks %q:\n%s", want, out)
		}
	}
	code, _, errb = runCLI(t, "switch", "show", "NO-SUCH", "<capture>", snap, "--intent", testIntent)
	if code != ExitError || !strings.Contains(errb, "Tab") {
		t.Errorf("unknown switch: code %d, %s", code, errb)
	}
}

func TestCheckFilters(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	_, all, _ := runCLI(t, "check", "<capture>", snap, "--intent", testIntent, "-v")
	_, one, errb := runCLI(t, "check", "<capture>", snap, "--intent", testIntent, "-v", "--switch", "DC1-LEF02")
	if !strings.Contains(one, "检查结果") || strings.Contains(one, "DC1-LEF01：") || len(one) >= len(all) {
		t.Errorf("--switch did not narrow the findings:\n%s\n%s", one, errb)
	}
	_, high, _ := runCLI(t, "check", "<capture>", snap, "--intent", testIntent, "--severity", "high")
	if strings.Contains(high, "[中]") || strings.Contains(high, "[低]") {
		t.Errorf("--severity high kept lower findings:\n%s", high)
	}
	if code, _, errb := runCLI(t, "check", "<capture>", snap, "--severity", "urgent"); code != ExitError || !strings.Contains(errb, "critical") {
		t.Errorf("invalid severity: code %d, %s", code, errb)
	}
}

func TestTopologyAndStatusGuideTheOperator(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	_, out, errb := runCLI(t, "topology", "<capture>", snap, "--intent", testIntent, "--matrix")
	if !strings.Contains(out, "区域") || !strings.Contains(out, "VTEP") {
		t.Errorf("topology:\n%s\n%s", out, errb)
	}
	_, out, _ = runCLI(t, "status", "<capture>", snap, "--intent", testIntent)
	if !strings.Contains(out, "主要问题") || !strings.Contains(out, "下一步：fabric switch show") {
		t.Errorf("status:\n%s", out)
	}
}

func TestStatusReportsMissingInventoryWithinSelector(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	code, out, errb := runCLI(t, "status", "<capture>", snap, "--intent", testIntent, "--region", "dc1", "-v")
	if code != ExitIncomplete || !strings.Contains(out, "DC1-BDR01") {
		t.Fatalf("missing inventory entry: %d %s %s", code, out, errb)
	}
	code, out, errb = runCLI(t, "status", "<capture>", snap, "--intent", testIntent, "--select", "role=leaf", "-v")
	if code != ExitIncomplete || strings.Contains(out, "DC1-BDR01") || !strings.Contains(out, "DC1-LEF01") {
		t.Fatalf("role scope: %d %s %s", code, out, errb)
	}
}

func TestCompletionOffersSwitchesAndRegions(t *testing.T) {
	t.Parallel()
	_, out, _ := runCLI(t, "__complete", "topology", "--intent", testIntent, "--switch", "DC1-L")
	if !strings.Contains(out, "DC1-LEF01\t") || strings.Contains(out, "DC1-SPN") {
		t.Errorf("switch completion:\n%s", out)
	}
	_, out, _ = runCLI(t, "__complete", "switch", "show", "--intent", testIntent, "")
	if !strings.Contains(out, "DC1-LEF02") {
		t.Errorf("positional completion:\n%s", out)
	}
	_, out, _ = runCLI(t, "__complete", "check", "--severity", "")
	if !strings.Contains(out, "critical") {
		t.Errorf("severity completion:\n%s", out)
	}
}

func TestTopologyDrawsTheFabric(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	_, out, errb := runCLI(t, "topology", "<capture>", snap, "--intent", testIntent)
	if !strings.Contains(out, "图例") || !strings.Contains(out, "DC1-LEF01") {
		t.Errorf("region diagram:\n%s\n%s", out, errb)
	}
	_, out, _ = runCLI(t, "topology", "<capture>", snap, "--intent", testIntent, "--switch", "DC1-LEF01")
	if !strings.Contains(out, "└──") || !strings.Contains(out, "DC1-LEF01") {
		t.Errorf("switch tree:\n%s", out)
	}
}

func TestImpactJudgesMaintenance(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	code, out, errb := runCLI(t, "impact", "DC1-LEF01", "<capture>", snap, "--intent", testIntent)
	if !strings.Contains(out, "维护影响评估") || !strings.Contains(out, "采样时") || !strings.Contains(out, "当前") || !strings.Contains(out, "--snapshot") || code == ExitError {
		t.Errorf("impact: code %d\n%s\n%s", code, out, errb)
	}
	if code, _, errb := runCLI(t, "impact", "NO-SUCH", "<capture>", snap, "--intent", testIntent); code != ExitError || !strings.Contains(errb, "Tab") {
		t.Errorf("unknown switch: code %d %s", code, errb)
	}
}

func TestPathReportsMissingEndpointEvidence(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	code, _, errb := runCLI(t, "path", "5254.dead.beef", "10.0.0.1", "<capture>", snap, "--intent", testIntent)
	if code != ExitIncomplete || !strings.Contains(errb, "fabric locate") {
		t.Errorf("unlearned endpoint: code %d %s", code, errb)
	}
}

func TestDiffReportsConfigurationChanges(t *testing.T) {
	t.Parallel()
	before, after := snapshotDir(t), snapshotDir(t)
	path := after + "/198.51.100.11/03-show-running-config.txt"
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(body, []byte("\nntp server 192.0.2.123 use-vrf management\nsnmp-server community s3cret group network-operator\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(after+"/198.51.100.11/03-show-running-config.json", []byte(`{"command":"show running-config","recorded_at":"2026-02-01T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, errb := runCLI(t, "diff", "<previous>", before, "<capture>", after, "--intent", testIntent, "-v")
	if code != ExitFindings || !strings.Contains(out, "+ ntp server 192.0.2.123") || !strings.Contains(out, "配置变化 1 台") {
		t.Fatalf("diff: code %d\n%s\n%s", code, out, errb)
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("diff leaked a community:\n%s", out)
	}
	if code, out, _ := runCLI(t, "diff", "<previous>", before, "<capture>", before, "--intent", testIntent); code != ExitOK || !strings.Contains(out, "没有变化") {
		t.Errorf("identical snapshots: code %d\n%s", code, out)
	}
}

func TestPinnedSelectionAndPartialRead(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	id := importCaptureFixture(t, &e, snapshotDir(t))
	layout := nboot.Env{Home: e.home, Environ: e.environ}
	bodies, err := filepath.Glob(filepath.Join(layout.EnvironmentDir("fixture"), "snapshots", id, "runtime", "198.51.100.12", "*-show-running-config.txt"))
	if err != nil || len(bodies) != 1 {
		t.Fatalf("expected one imported config: %v %v", bodies, err)
	}
	if err := os.WriteFile(bodies[0], []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(testIntent)
	if err != nil {
		t.Fatal(err)
	}
	intent := filepath.Join(t.TempDir(), "intent.yaml")
	in, err := fabric.DecodeIntent(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, ok := in.Locate("DC1-LEF01")
	if !ok {
		t.Fatal("missing leaf in intent fixture")
	}
	leaf.Labels, leaf.Aliases = map[string]string{"rack": "blue"}, []string{"rack-a-leaf"}
	_, peer, ok := in.Locate("DC1-LEF02")
	if !ok {
		t.Fatal("missing peer in intent fixture")
	}
	peer.Labels = map[string]string{"rack": "red"}
	labelled, err := fabric.EncodeIntent(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(intent, labelled, 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(args ...string) int { out.Reset(); diag.Reset(); return run(t.Context(), args, e) }
	for _, scope := range [][]string{{"--select", "label:rack=blue"}, {"--select", "hostname=rack-a-leaf", "--exclude", "label:rack=red"}, {"--select", "198.51.100.11"}} {
		code := invoke(append([]string{"diff", "--from", id, "--snapshot", id, "--intent", intent, "--json"}, scope...)...)
		if code != ExitOK || !strings.Contains(out.String(), "DC1-LEF01") || strings.Contains(out.String(), "DC1-LEF02") {
			t.Fatalf("selected diff %v: %d %s %s", scope, code, out.String(), diag.String())
		}
	}
	code := invoke("status", "--snapshot", id, "--intent", intent, "--json")
	var doc struct{ Freshness []cache.Freshness }
	if code != ExitIncomplete || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Freshness) != 2 || !strings.Contains(out.String(), "DC1-LEF01") {
		t.Fatalf("partial status: %d %s %s", code, out.String(), diag.String())
	}
	for _, f := range doc.Freshness {
		if (f.Device.Mgmt.String() == "198.51.100.12") != (f.Failure != "") {
			t.Fatalf("incorrect device failure: %+v", f)
		}
	}
}

func TestFindingThresholdPreservesReport(t *testing.T) {
	t.Parallel()
	g := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 2, Networks: 2, LocalHosts: 2, RemoteHosts: 2})
	host := g.Intent.Regions[0].Switches[0].Mgmt.Addr
	g.Outputs[host]["show running-config"] += "\nvrf context UNUSED\n"
	dir := t.TempDir()
	if err := g.Write(dir); err != nil {
		t.Fatal(err)
	}
	body, err := fabric.EncodeIntent(g.Intent)
	if err != nil {
		t.Fatal(err)
	}
	intent := filepath.Join(t.TempDir(), "intent.yaml")
	if err := os.WriteFile(intent, body, 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	id := importCaptureFixture(t, &e, dir)
	for _, tc := range []struct {
		flags   []string
		code    int
		visible bool
	}{
		{nil, ExitFindings, true},
		{[]string{"--fail-on", "critical"}, ExitOK, true},
		{[]string{"--severity", "critical", "--fail-on", "low"}, ExitFindings, false},
	} {
		out.Reset()
		diag.Reset()
		code := run(t.Context(), append([]string{"check", "--snapshot", id, "--intent", intent, "--json"}, tc.flags...), e)
		if code != tc.code || strings.Contains(out.String(), "UNUSED") != tc.visible {
			t.Fatalf("flags %v: exit %d, want %d, report contains VRF %t, diagnostic %s", tc.flags, code, tc.code, strings.Contains(out.String(), "UNUSED"), diag.String())
		}
	}
}

func TestLocateHonorsUnobservedSelectedMembers(t *testing.T) {
	t.Parallel()
	snap := snapshotDir(t)
	args := []string{"locate", "00:50:56:00:ff:ff", "<capture>", snap, "--intent", testIntent}
	code, out, errb := runCLI(t, args...)
	if code != ExitIncomplete || !strings.Contains(out, "DC1-BDR01") {
		t.Fatalf("missing border was not reported: %d %s %s", code, out, errb)
	}
	_, out, _ = runCLI(t, append(args, "--select", "role=leaf")...)
	if strings.Contains(out, "DC1-BDR01") {
		t.Errorf("border outside selector: %s", out)
	}
}
