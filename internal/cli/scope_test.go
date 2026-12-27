package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectHostIntersectsIntent(t *testing.T) {
	t.Parallel()
	for _, format := range [][]string{{"--json"}, {"--format", "json"}} {
		args := []string{"collect", "--no-settings", "--intent", testIntent, "--host", "198.51.100.11", "--dry-run", "--quiet"}
		code, out, diag := runCLI(t, append(args, format...)...)
		var doc struct {
			Result struct{ Targets []json.RawMessage }
		}
		if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || len(doc.Result.Targets) != 1 || !strings.Contains(string(doc.Result.Targets[0]), "198.51.100.11") {
			t.Fatalf("%d %s %s", code, out, diag)
		}
	}
}
func TestParallelBoundAtEveryEntry(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"0", "501", "-1"} {
		file := filepath.Join(t.TempDir(), "fabric.yml")
		if err := os.WriteFile(file, []byte("parallel: "+value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"settings", "validate", file}, {"settings", "import", file, "--dry-run"}, {"collect", "--dry-run", "--settings", file}, {"collect", "--dry-run", "--parallel", value}} {
			code, out, _ := runCLI(t, append(args, "--json")...)
			if code == 0 || !json.Valid([]byte(out)) {
				t.Fatalf("%v: exit %d %s", args, code, out)
			}
		}
	}
}

func TestIntentMigrationOnlyPrintsPreview(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(testIntent)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.NewReplacer("schema: 2", "schema: 1", "placement: all, ", "", "placement: selected, ", "").Replace(string(raw))
	file := filepath.Join(t.TempDir(), "original.yml")
	if err := os.WriteFile(file, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := runCLI(t, "intent", "migrate", "--file", file, "--no-settings", "--json")
	var doc struct {
		Operation string
		Result    struct {
			SourceDigest string `json:"source_digest"`
			Intent       struct{ Schema int }
		}
	}
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || doc.Operation != "fabric.intent.migrate" || len(doc.Result.SourceDigest) != 64 || doc.Result.Intent.Schema != 2 {
		t.Fatalf("migration result %d %.180s %s", code, out, diag)
	}
	after, err := os.ReadFile(file)
	if err != nil || string(after) != old {
		t.Fatal("overwrote migration source")
	}
}
