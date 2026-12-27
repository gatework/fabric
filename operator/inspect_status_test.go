package operator

import (
	"testing"
)

func TestMissingObservationsDoNotEraseDecisions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status, code, want string
		issues             int
	}{
		{"ok", "", "partial", 1},
		{"findings", "path_failed", "findings", 2},
		{"failed", "invalid_baseline", "failed", 2},
		{"partial", "scope_ambiguous", "partial", 2},
		{"partial", "evidence_incomplete", "partial", 1},
	} {
		doc := inspectionDocument("fabric.status", nil, tc.status, tc.code, true)
		issues, ok := doc["issues"].([]any)
		if !ok || len(issues) != tc.issues || doc["status"] != tc.want {
			t.Fatal(tc, doc)
		}
		first, _ := issues[0].(map[string]string)
		last, _ := issues[len(issues)-1].(map[string]string)
		if tc.code != "" && first["code"] != tc.code || last["code"] != "evidence_incomplete" {
			t.Fatal(tc, doc)
		}
	}
}
