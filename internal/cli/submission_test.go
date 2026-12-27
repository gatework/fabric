package cli

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestSameSubmissionSkipsReallocation(t *testing.T) {
	t.Parallel()
	intent := intentCopy(t)
	args := []string{"tenant", "add", "--intent", intent, "--region", "dc1", "--name", "DMZ", "--idempotency-key", "retry", "--json"}
	var id string
	for i := range 2 {
		var receipt struct {
			Result struct {
				RequestID string `json:"request_id"`
				Committed bool   `json:"committed"`
			}
		}
		if err := json.Unmarshal([]byte(runOK(t, args...)), &receipt); err != nil {
			t.Fatal(err)
		}
		if !receipt.Result.Committed || receipt.Result.RequestID == "" || i > 0 && receipt.Result.RequestID != id {
			t.Fatalf("wrong receipt: %+v", receipt)
		}
		id = receipt.Result.RequestID
	}
	var out, stderr bytes.Buffer
	args[7] = "OTHER"
	if runFixture(t, args, testEnv(&out, &stderr)) == ExitOK {
		t.Fatal("changed key input accepted")
	}
}
