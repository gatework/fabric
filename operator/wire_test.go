package operator

import (
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
)

func TestRollbackPlanUsageMatchesCLI(t *testing.T) {
	t.Parallel()
	for _, ops := range [][]op.Operation{Operations(), OperationsForEnvironment("lab", t.TempDir())} {
		found := false
		for _, item := range ops {
			if item.ID == "fabric.change.rollback_plan" {
				found = true
				if item.Usage != strings.Join(item.Route, " ") || item.Usage != "fabric change --plan --rollback-from EXECUTION_ID --switch IP" {
					t.Errorf("rollback usage %q disagrees with CLI route %q", item.Usage, item.Route)
				}
			}
		}
		if !found {
			t.Fatal("missing rollback planner")
		}
	}
}

func TestResultSchemaIsPrivateToEachDeclaration(t *testing.T) {
	t.Parallel()
	shape := func() map[string]any {
		t.Helper()
		item := op.Operation{ID: "fabric.adopt"}
		declareResult(&item)
		props, _ := item.OutputSchema["properties"].(map[string]any)
		result, _ := props["result"].(map[string]any)
		choices, _ := result["anyOf"].([]any)
		if len(choices) == 0 {
			t.Fatal("missing result shape")
		}
		m, _ := choices[0].(map[string]any)
		if m == nil {
			t.Fatal("invalid result shape")
		}
		return m
	}
	first := shape()
	first["unexpected"] = true
	if _, ok := shape()["unexpected"]; ok {
		t.Fatal("a caller changed the shared result contract")
	}
}

func TestLinkedApplyExposesOnlyHumanHandoff(t *testing.T) {
	t.Parallel()
	for _, catalog := range [][]op.Operation{Operations(), OperationsForEnvironment("lab", t.TempDir())} {
		found := false
		for _, route := range catalog {
			if route.ID == "fabric.intent.migrate" {
				t.Fatal("local migration exposed in linked catalog")
			}
			if route.ID != "fabric.change.apply" {
				continue
			}
			found = true
			if route.Effect != "operator_cli" {
				t.Fatalf("unexpected write effect %s", route.Effect)
			}
			if review, execute := route.ManagedChange(); review != nil || execute != nil {
				t.Fatal("bound write callbacks")
			}
			if review, execute := route.ManagedChangeForEnvironment("lab", t.TempDir()); review != nil || execute != nil {
				t.Fatal("late-bound write callbacks")
			}
		}
		if !found {
			t.Fatal("missing human handoff")
		}
	}
}
