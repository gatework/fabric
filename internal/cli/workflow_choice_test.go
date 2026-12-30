package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
)

func TestWorkflowChoiceCopiesPinnedPath(t *testing.T) {
	t.Parallel()
	cmd := &cobra.Command{Use: "path", Annotations: map[string]string{"gatework.dev/launcher": "netops"}}
	cmd.Flags().String("identity-key-file", "", "")
	if err := cmd.Flags().Set("identity-key-file", "test dir/key"); err != nil {
		t.Fatal(err)
	}
	w := app.WorkflowResult{Task: "path", Choose: "source", Candidates: []app.ObjectRef{{ID: "first"}, {ID: "second"}},
		TaskPage: choiceBatch("shown"),
		Scope:    app.WorkflowScope{Environment: "lab", Fields: []string{"ip"}, Devices: 2}}
	q := app.WorkflowRequest{Task: "path", Source: "192.0.2.1", Target: "192.0.2.2", Region: "dc1", VRF: "blue team", VLAN: 10, VNI: 10010, Limit: 4, Previous: "old"}
	var out bytes.Buffer
	e := env{stdout: &out, stdin: unexpectedInput{t: t}}
	if again, err := showWorkflow(cmd, e, &q, w, false); err != nil || again {
		t.Fatalf("non-interactive selection %v %v", again, err)
	}
	for _, want := range []string{"netops fabric workflow path 192.0.2.2 --identity-key-file 'test dir/key' --environment lab", "--source-id first", "--source-id second", "--region dc1 --vrf 'blue team' --vlan 10 --vni 10010 --collection-id shown --previous-collection-id old --limit 4 --allow-field ip"} {
		if !strings.Contains(out.String(), want) || strings.Contains(out.String(), q.Source) {
			t.Fatalf("expected %q in %s", want, out.String())
		}
	}
	w.Choose, w.Scope.Source = "target", "resolved"
	got := workflowChoiceCommand(cmd, w, q, "dst")
	if !strings.Contains(got, "--source-id resolved --target-id dst") || strings.Contains(got, "192.0.2.") {
		t.Fatal(got)
	}
}

func TestWorkflowChoicePublicProjection(t *testing.T) {
	t.Parallel()
	w := app.WorkflowResult{Task: "impact", Choose: "target", Candidates: []app.ObjectRef{{ID: "device"}},
		TaskPage: choiceBatch("batch"),
		Scope:    app.WorkflowScope{Environment: "lab", Region: "dc1", Fields: []string{"hostname"}}}
	var out bytes.Buffer
	if err := RenderWorkflow(&out, w, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "netops evidence fabric.workflow --environment lab --task impact --target-id device --region dc1 --collection-id batch --allow-field hostname") {
		t.Fatal(out.String())
	}
	cmd := &cobra.Command{Use: "workflow"}
	cmd.Flags().String("context-ref", "", "")
	if err := cmd.Flags().Set("context-ref", "private"); err != nil {
		t.Fatal(err)
	}
	w.Task, w.Choose = "path", "source"
	if got := workflowChoiceCommand(cmd, w, app.WorkflowRequest{Target: "192.0.2.9"}, "src"); got != "" {
		t.Fatal(got)
	}
}

func TestWorkflowUnknownScopeIsNotZero(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"no_new_observation", "collection_unavailable"} {
		var out bytes.Buffer
		w := app.WorkflowResult{Task: "status", Scope: app.WorkflowScope{Environment: "lab"}}
		w.GapCount, w.Gaps = 1, []app.Gap{{Code: code}}
		if err := RenderWorkflow(&out, w, false); err != nil || strings.Contains(out.String(), "0 台") || !strings.Contains(out.String(), "设备数待核") {
			t.Fatalf("%s %s %v", code, out.String(), err)
		}
	}
}

func choiceBatch(id string) app.TaskPage {
	var page app.TaskPage
	page.Collection = id
	return page
}
