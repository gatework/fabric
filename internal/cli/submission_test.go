package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSameSubmissionSkipsReallocation(t *testing.T) {
	t.Parallel()
	intent := intentCopy(t)
	args := []string{"tenant", "add", "--intent", intent, "--region", "dc1", "--name", "DMZ", "--save", "--revision", intentRevision(t, intent), "--idempotency-key", "retry", "--json"}
	confirm := resourcePreviewDigest(t, runOK(t, append(args[:8:8], "--json")...))
	args = append(args, "--confirm", confirm)
	var id string
	for i := range 2 {
		var receipt struct {
			Result struct {
				RequestID     string `json:"request_id"`
				PreviewDigest string `json:"preview_digest"`
				Confirmed     bool
				Committed     bool            `json:"committed"`
				Replayed      bool            `json:"replayed"`
				Handoff       planHandoffInfo `json:"handoff"`
			}
		}
		if err := json.Unmarshal([]byte(runOK(t, args...)), &receipt); err != nil {
			t.Fatal(err)
		}
		if !receipt.Result.Confirmed || receipt.Result.PreviewDigest != confirm || !receipt.Result.Committed || receipt.Result.RequestID == "" || i > 0 && receipt.Result.RequestID != id {
			t.Fatalf("wrong receipt: %+v", receipt)
		}
		if receipt.Result.Replayed != (i > 0) || i > 0 && receipt.Result.Handoff.Action != "receipt_only" {
			t.Fatalf("historical receipt treated as new submission: %+v", receipt)
		}
		id = receipt.Result.RequestID
	}
	var out, stderr bytes.Buffer
	args[7] = "OTHER"
	if runFixture(t, args, testEnv(&out, &stderr)) == ExitOK {
		t.Fatal("changed key input accepted")
	}
}

func TestResourceSaveGuard(t *testing.T) {
	t.Parallel()
	intent := intentCopy(t)
	revision := intentRevision(t, intent)
	base := []string{"tenant", "add", "--intent", intent, "--region", "dc1", "--name", "DMZ"}
	confirm := resourcePreviewDigest(t, runOK(t, append(base, "--json")...))
	for _, flags := range [][]string{
		{"--save"},
		{"--save", "--revision", revision},
		{"--save", "--revision", revision, "--idempotency-key", "key"},
		{"--save", "--revision", revision, "--confirm", "bad", "--idempotency-key", "key"},
		{"--save", "--revision", revision, "--confirm", confirm, "--json"},
		{"--save", "--revision", revision, "--confirm", confirm, "--idempotency-key", " "},
		{"--confirm", confirm},
		{"--save", "--revision", revision, "--idempotency-key", "key", "--dry-run"},
		{"--save", "--revision", "invalid", "--idempotency-key", "key"},
		{"--revision", revision, "--idempotency-key", "key"},
		{"--idempotency-key", "key"},
	} {
		if code, _, _ := runCLI(t, append(base, flags...)...); code != ExitError {
			t.Fatalf("accepted %v, code %d", flags, code)
		}
	}
	if code, out, _ := runCLI(t, append(base, "--save", "--revision", strings.Repeat("f", 64), "--confirm", confirm, "--idempotency-key", "stale", "--json")...); code != ExitIncomplete || !strings.Contains(out, "intent_changed") {
		t.Fatalf("stale %d %s", code, out)
	}
	if got := intentRevision(t, intent); got != revision {
		t.Fatal("guard failure changed intent")
	}
}
