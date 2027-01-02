package cli

import (
	"bytes"
	"encoding/json/v2"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
)

func TestCompletionArtifacts(t *testing.T) {
	t.Parallel()
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		var out, diag bytes.Buffer
		code := run(t.Context(), []string{"completion", shell, "--format", "json"}, testEnv(&out, &diag))
		var doc struct {
			Result struct {
				Shell  string `json:"shell"`
				Script string `json:"script"`
			} `json:"result"`
		}
		if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Result.Shell != shell || !strings.Contains(doc.Result.Script, "fabric") {
			t.Fatalf("%s: %d %.120s %s", shell, code, &out, &diag)
		}
	}
}

func TestFleetFreshnessSummary(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	c := newParse(env{})
	c.Flags().Bool("json", false, "")
	rows := make([]cache.Freshness, 83)
	for i := range rows {
		rows[i].Failure = "incomplete"
	}
	fleetFreshness(c, &out, rows)
	if strings.Count(out.String(), "\n") != 1 || !strings.Contains(out.String(), "83/83") {
		t.Fatal(&out)
	}
	out.Reset()
	if err := c.Flags().Set("json", "true"); err != nil {
		t.Fatal(err)
	}
	fleetFreshness(c, &out, rows)
	if out.Len() > 0 {
		t.Fatal(&out)
	}
}

func TestParseSummary(t *testing.T) {
	t.Parallel()
	out := runOK(t, "parse", "--file", "../../vendors/nxos/testdata/leaf.cfg")
	if !strings.Contains(out, "DC1-LEF01") || !strings.Contains(out, "VLAN 5") || strings.Count(out, "\n") > 1 {
		t.Fatal(out)
	}
}

// Enumerate the published tree without invoking business handlers. Help and
// flag failures must both be safe to feed directly to a JSON decoder.
func TestMachineOutputAcrossCommands(t *testing.T) {
	t.Parallel()
	var visit func(*cobra.Command)
	visit = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		path := strings.Fields(c.CommandPath())[1:]
		for _, flags := range [][]string{{"--help"}, {"--json", "--help"}, {"--format", "json", "--help"}, {"--json", "--fabric-test-unknown"}, {"--format", "json", "--fabric-test-unknown"}} {
			var out, diag bytes.Buffer
			args := slices.Concat(path, flags)
			code := run(t.Context(), args, testEnv(&out, &diag))
			if len(flags) == 1 {
				if code != 0 || out.Len() == 0 {
					t.Fatalf("%v: %d %.150s", args, code, &diag)
				}
				continue
			}
			var doc struct {
				Schema    string `json:"schema"`
				Operation string `json:"operation"`
				Status    string `json:"status"`
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation == "" || doc.Status == "" || (code == 0) != slices.Contains(flags, "--help") {
				t.Fatalf("%v: %d %v %.150s %.150s", args, code, err, &out, &diag)
			}
		}
		for _, child := range c.Commands() {
			visit(child)
		}
	}
	visit(OperatorCommands())
}

func TestActionableMissingInputs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, field, hint string }{
		{"backup", "snapshot", "snapshot list"},
		{"risk list", "collection-id", "evidence collections"},
		{"impact", "arguments", "交换机名"},
		{"parse", "file", "parse --help"},
	} {
		args := strings.Fields(tc.name)
		code, _, diag := runCLI(t, args...)
		if code != ExitError || !strings.Contains(diag, tc.hint) {
			t.Fatal(tc.name, code, diag)
		}
		code, out, _ := runCLI(t, append(args, "--json")...)
		var doc struct {
			Issues []struct {
				Field  string `json:"field"`
				Reason string `json:"reason"`
			} `json:"issues"`
		}
		if code != ExitError || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Issues) != 1 || doc.Issues[0].Field != tc.field || doc.Issues[0].Reason != "required" {
			t.Fatalf("%s: %s", tc.name, out)
		}
	}
}
