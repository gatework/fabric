package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyRequiresExplicitFullDigest(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a", 64)
	root := t.TempDir()
	ledger := filepath.Join(root, "executions")
	for _, tc := range []struct{ plan, confirm string }{
		{id, ""}, {id, id[:12]}, {id, strings.Repeat("b", 64)}, {id, strings.ToUpper(id)}, {id[:12], id[:12]},
	} {
		for _, args := range [][]string{
			{"change", "apply", tc.plan},
			{"deploy", "apply", "--plan", filepath.Join(root, tc.plan)},
		} {
			var out, diag bytes.Buffer
			e := testEnv(&out, &diag)
			input := strings.NewReader(id + "\n")
			e.stdin = input
			args = append(args, "--plans", root, "--journal", ledger)
			if tc.confirm != "" {
				args = append(args, "--confirm", tc.confirm)
			}
			if code := run(t.Context(), args, e); code != ExitError || !strings.Contains(diag.String(), "--confirm") || input.Len() != len(id)+1 {
				t.Errorf("%v: code %d, stderr %q, remaining input %d", args, code, diag.String(), input.Len())
			}
		}
	}
	if code, _, msg := runCLI(t, "deploy", "apply", "--plan", filepath.Join(t.TempDir(), id), "--plans", root, "--journal", ledger, "--confirm", id); code != ExitError || !strings.Contains(msg, "计划根目录") {
		t.Fatalf("cross-environment plan: %d %s", code, msg)
	}
	if _, err := os.Stat(ledger); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("execution store after rejected confirmations: %v", err)
	}
}
