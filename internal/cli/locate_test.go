package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/topology"
)

func TestLocateBackupCannotProveAbsence(t *testing.T) {
	t.Parallel()
	dir := snapshotDir(t)
	for _, flags := range [][]string{nil, {"--detail"}} {
		args := []string{"locate", "10.10.100.21", "<capture>", dir, "--intent", testIntent, "--fabric", "dc1"}
		code, out, diag := runCLI(t, append(args, flags...)...)
		if code != ExitIncomplete || !strings.Contains(out, "当前证据不足") || strings.Contains(out, "未找到") || strings.Contains(out, "未观测到该终端") {
			t.Fatalf("unexpected status %d %s %s", code, out, diag)
		}
	}
}

func TestLocateNextCommandReplaysOriginalScope(t *testing.T) {
	t.Parallel()
	dir := snapshotDir(t)
	for cmd, sample := range map[string]string{
		"show l2route evpn mac-ip all": "macip_new",
		"show l2route evpn mac all":    "l2routes",
		"show mac address-table":       "macs",
		"show nve vni":                 "nve_vni",
	} {
		b, err := os.ReadFile("../../vendors/nxos/testdata/" + sample + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(dir, "198.51.100.11", "04-"+strings.ReplaceAll(cmd, " ", "-"))
		if err := os.WriteFile(name+".txt", b, 0600); err != nil {
			t.Fatal(err)
		}
		meta := `{"command":"` + cmd + `","recorded_at":"2026-01-01T00:00:00Z"}`
		if err := os.WriteFile(name+".json", []byte(meta), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	snapshot := importNamedCaptureFixture(t, &e, dir, map[string]string{"198.51.100.11": "DC1-LEF01", "198.51.100.12": "DC1-LEF02"})
	args := []string{"locate", "10.10.100.21", "--environment", "fixture", "--snapshot", snapshot, "--select", "DC1-LEF01", "--intent", testIntent, "--offline"}
	code := run(t.Context(), args, e)
	line, _, _ := strings.Cut(out.String(), "下一步  ")
	for _, s := range []string{"仅远端", "VRF PROD", "VNI 10100", "10.0.1.200", "BGP", "5254.00aa.0001"} {
		if !strings.Contains(line, s) || code == ExitError {
			t.Fatalf("missing %q in code=%d %s %s", s, code, out.String(), diag.String())
		}
	}
	_, next, ok := strings.Cut(out.String(), "下一步  ")
	if !ok || !strings.HasPrefix(next, "fabric locate ") || !strings.Contains(next, "--fabric dc1 --vrf PROD --vni 10100") || !strings.Contains(next, "--select DC1-LEF01") || !strings.Contains(next, "--snapshot "+snapshot) || !strings.Contains(next, "--offline") {
		t.Fatalf("scope lost %s", next)
	}
	for _, tc := range []struct {
		name, operation string
		version         int
		argv            []string
	}{
		{"v2", "fabric.locate", 2, args},
		{"detail", "fabric.locate.detail", 1, strings.Fields(next)[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			e := e
			e.stdout, e.stderr = &out, &diag
			code := run(t.Context(), append(tc.argv, "--json"), e)
			var doc struct {
				Schema, Operation string
				Version           int `json:"result_version"`
				Result            struct {
					Status string
					Remote []endpoint.Location
					Groups []endpoint.Group
				}
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code == ExitError || doc.Schema != "gatework.operation.v2" || doc.Version != tc.version || doc.Operation != tc.operation || doc.Result.Status != "remote_only" {
				t.Fatalf("schema=%s op=%s v%d code=%d %v %.600s %s", doc.Schema, doc.Operation, doc.Version, code, err, out.String(), diag.String())
			}
			rows := doc.Result.Remote
			if tc.name == "detail" {
				if len(doc.Result.Groups) != 1 || len(rows) != 0 {
					t.Fatal(doc.Result)
				}
				rows = doc.Result.Groups[0].Remote
			}
			if len(rows) != 2 || rows[0].VTEP != "10.0.1.200" || rows[0].Region != "dc1" || rows[0].VRF != "PROD" {
				t.Fatal(rows)
			}
		})
	}
}

func TestLocateNextCommandLinkedAndQuoted(t *testing.T) {
	t.Parallel()
	c := &cobra.Command{Use: "path", Annotations: map[string]string{"gatework.dev/launcher": "netops"}}
	f := c.Flags()
	f.String("environment", "", "")
	f.String("collection", "", "")
	f.StringArray("select", nil, "")
	f.StringArray("exclude", nil, "")
	f.Bool("live", false, "")
	f.String("env-file", "", "")
	if err := f.Parse([]string{"--environment", "lab", "--select", "alpha", "--select", "beta", "--exclude", "role=border", "--collection", "batch-A", "--live", "--env-file", "hidden"}); err != nil {
		t.Fatal(err)
	}
	got := locateCommand(c, "192.0.2.1", endpoint.Scope{Region: "dc1", VRF: "blue team", VNI: 10100})
	want := "netops fabric locate 192.0.2.1 --fabric dc1 --vrf 'blue team' --vni 10100 --detail --environment lab --collection batch-A --select alpha --select beta --exclude role=border"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTraceShowsCandidatesAndDisambiguatesSameNames(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	tr := reach.Trace{
		From: reach.End{Region: "a", Switch: "leaf1"}, To: reach.End{Region: "b", Switch: "leaf1"}, Verdict: topology.VerdictUnknown,
	}
	printTrace(&out, tr)
	if !strings.Contains(out.String(), "[a/leaf1]  ?  [b/leaf1]") {
		t.Fatal(out.String())
	}
	tr.To = reach.End{Region: "a", Switch: "leaf2"}
	tr.Spines = []string{"s1", "s2"}
	out.Reset()
	printTrace(&out, tr)
	if !strings.Contains(out.String(), "候选 2") || strings.Contains(out.String(), "ECMP 2") {
		t.Fatal(out.String())
	}
}

func TestLocateUnreliableTimeline(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"local", "dual_homed", "remote_only", "conflict", "ambiguous", "not_found", "incomplete"} {
		if locateStatus(status, true) != "incomplete" || locateStatus(status, false) != status {
			t.Errorf("unexpected verdict for %q", status)
		}
	}
}
