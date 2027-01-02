package command

import (
	"bytes"
	"encoding/json/v2"
	"testing"
)

func TestCatalogFormats(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"commands", "--format", "json"}, {"--format=json", "commands"}, {"--json", "commands"}, {"commands", "--json", "--bad"}} {
		var out, diag bytes.Buffer
		code := runCatalog(t.Context(), args, &out, &diag)
		var doc struct {
			Operation string `json:"operation"`
			Status    string `json:"status"`
			Result    struct {
				Commands []struct {
					Path string `json:"path"`
				} `json:"commands"`
			} `json:"result"`
		}
		if !catalogRequest(args) || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Operation != "fabric.commands" {
			t.Fatalf("%v: %d %.160s %s", args, code, &out, &diag)
		}
		if args[len(args)-1] == "--bad" {
			if code != 2 || doc.Status != "invalid" {
				t.Fatal(args, code, doc.Status)
			}
		} else if code != 0 || len(doc.Result.Commands) == 0 {
			t.Fatal(args, code, doc.Status)
		}
	}
	if catalogRequest([]string{"parse", "--file", "commands"}) {
		t.Fatal("intercepted a file name")
	}
}
