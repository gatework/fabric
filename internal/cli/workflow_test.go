package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/gatework/fabric/internal/app"
)

func TestWorkflowPrintsReplayablePages(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	var result app.WorkflowResult
	result.Task = "locate"
	result.Scope = app.WorkflowScope{Environment: "lab", Fields: []string{"ip", "mac"}}
	result.Collection = "batch"
	result.RefreshTargets = 2
	result.Actions = []app.NextAction{
		{Operation: "fabric.workflow", Reason: "next_page", Arguments: map[string]any{"task": "locate", "collection_id": "batch", "target": "192.0.2.4", "limit": 5, "vrf": "blue team", "cursor": "5.abc"}},
		{Operation: "fabric.collect.preview", Arguments: map[string]any{"subject_id": "first", "dimension": []string{"configuration", "macs"}}},
		{Operation: "fabric.collect.preview", Arguments: map[string]any{"subject_id": "second", "dimension": []any{"configuration", "vpc"}}},
	}
	if err := RenderWorkflow(&out, result, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"netops evidence fabric.workflow --environment lab --task locate --target 192.0.2.4 --vrf 'blue team' --collection-id batch --limit 5 --cursor 5.abc --allow-field ip,mac", "--subject-id first --dimension configuration --dimension macs", "--subject-id second --dimension configuration --dimension vpc"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out.String())
		}
	}
}

type unexpectedInput struct{ t *testing.T }

func (in unexpectedInput) Read([]byte) (int, error) {
	in.t.Fatal("scripts must not wait for a selection")
	return 0, nil
}

func TestWorkflowNonTerminalNeverReads(t *testing.T) {
	t.Parallel()
	if n, err := promptSelection(env{stdin: unexpectedInput{t: t}}, 3); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestDailyFiltersPreserveScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"vlan", " 100 ", true}, {"vni", " 10100 ", true}, {"vni", "bad", false}, {"vlan", "", false}, {"vrf", " ", false},
	} {
		t.Run(tc.name+"-"+tc.value, func(t *testing.T) {
			t.Parallel()
			f := pflag.NewFlagSet("scope", pflag.ContinueOnError)
			f.String(tc.name, "", "")
			if err := f.Set(tc.name, tc.value); err != nil {
				t.Fatal(err)
			}
			var q app.WorkflowRequest
			err := dailyFilters(f, &q)
			if (err == nil) != tc.valid || tc.valid && q.VLAN != 100 && q.VNI != 10100 {
				t.Fatalf("unexpected scope %+v %v", q, err)
			}
		})
	}
}

func TestDailyTextAndFollowUp(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--offline"}, {"--offline", "--format", "text"}, {"--json=false"}, {"--json"}, {"--format", "json"}} {
		cmd, _, err := OperatorCommands().Find([]string{"status"})
		if err != nil {
			t.Fatal(err)
		}
		cmd.SetContext(t.Context())
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		if !dailyEligible(cmd, env{}) {
			t.Fatalf("format changed evidence selection: %v", args)
		}
		follow := workflowFollowUp(cmd, app.WorkflowScope{Environment: "lab"}, "fabric.workflow", map[string]any{"context_ref": "pinned", "cursor": "next"})
		next, _, err := cmd.Root().Find([]string{"workflow"})
		if err != nil {
			t.Fatal(err)
		}
		if err := next.ParseFlags(strings.Fields(follow)[2:]); err != nil {
			t.Fatalf("%s: %v", follow, err)
		}
		if ref, _ := next.Flags().GetString("context-ref"); ref != "pinned" {
			t.Fatal(follow)
		}
	}
}

func TestGroupGapsKeepsReasonsAndDetails(t *testing.T) {
	t.Parallel()
	gaps := []app.Gap{{Code: "missing", Dimension: "lldp", Subject: "leaf1"}, {Code: "missing", Dimension: "lldp", Subject: "leaf2"}, {Code: "missing", Dimension: "lldp", Subject: "leaf3", Reason: "stale"}}
	summary := groupGaps(gaps, false)
	if len(summary) != 2 || !strings.Contains(summary[0].Subject, "2 项") || summary[1].Subject != "leaf3" || groupGaps(gaps, true)[0].Subject != "leaf1" {
		t.Fatal(summary, gaps)
	}
}
