package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gatework/fabric/internal/app"
)

func TestReferenceLocalLifecycle(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	call := func(args ...string) string {
		t.Helper()
		out.Reset()
		diag.Reset()
		args = append([]string{"reference"}, args...)
		args = append(args, "--environment", "lab", "--json")
		if code := run(t.Context(), args, e); code != ExitOK {
			t.Fatalf("%s: %d %s %s", args[1], code, out.String(), diag.String())
		}
		if strings.Contains(out.String(), "198.51.100.") || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), "fabric.registry."+args[1]) {
			t.Fatalf("unexpected document %s", out.String())
		}
		return out.String()
	}
	args := []string{"register", "--kind", "intent", "--version", "rev-1", "--file", testIntent}
	registered := call(args...)
	var doc struct{ Result app.ReferenceInfo }
	if err := json.Unmarshal([]byte(registered), &doc); err != nil || doc.Result.Digest == "" || doc.Result.Active {
		t.Fatal(registered, err)
	}
	res := call("activate", "--kind", "intent", "--version", "rev-1", "--digest", doc.Result.Digest)
	if !strings.Contains(res, `"active":true`) {
		t.Fatal(res)
	}
	for _, data := range []string{call("list"), call("show", "--kind", "intent", "--version", "rev-1")} {
		if !strings.Contains(data, doc.Result.Digest) {
			t.Fatal(data)
		}
	}
}
