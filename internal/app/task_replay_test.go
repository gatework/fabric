package app

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	op "github.com/gatework/netops/v2/operator"
)

// A table repeated throughout the roster still needs a valid receipt on
// the very last member, including for actions that do not show that table.
func TestTaskReplayRejectsLateDamagedReceipt(t *testing.T) {
	t.Parallel()
	path := taskFleet(t, taskPipelineThreshold+1)
	key := filepath.Join(t.TempDir(), "key")
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	caller, err := LocalCaller("lab", key, map[string]bool{"ip": true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := op.WithCaller(t.Context(), caller)
	q := InsightRequest{Environment: "lab", Collection: "batch", IP: "10.10.100.31"}
	if first, err := ReadInsight(ctx, path, "endpoint.lookup", q); err != nil || len(first.Rows) == 0 {
		t.Fatalf("first read returned %v with %d rows", err, len(first.Rows))
	}
	updateScanDB(t, path, `UPDATE observations SET body_sha256=printf('%064d',0)
 WHERE observation_id=(SELECT observation_id FROM observations WHERE collection_id='batch' AND sequence=2 ORDER BY device_key DESC LIMIT 1)`)
	for _, action := range []string{"endpoint.lookup", "gateway.inspect", "peers.inspect"} {
		if action != "endpoint.lookup" {
			q.IP = ""
		}
		if p, err := ReadInsight(ctx, path, action, q); err == nil || len(p.Rows) != 0 || len(p.Evidence) != 0 {
			t.Errorf("%s exposed a damaged roster: %d rows, %d proofs, %v", action, len(p.Rows), len(p.Evidence), err)
		}
	}
}
