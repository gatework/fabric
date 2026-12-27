package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/fabric/internal/app"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

func TestAtomicRegistry(t *testing.T) {
	req := modelRequest(t, "nve_peers", "nve_peers", "Interface Peer-IP State\nnve1 192.0.2.20 Down\n")
	root := replaytest.Publish(t, req)
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "scope")
	if err := os.WriteFile(key, bytes.Repeat([]byte{3}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_IDENTITY_KEY_FILE", key)
	ctx := t.Context()
	if _, err := app.ScanRisk(ctx, path, "lab", req.Ref.ID, true); err != nil {
		t.Fatal(err)
	}
	r, err := op.NewRegistry(OperationsForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"object.resolve", "fact.list", "relation.list", "endpoint.attachments", "segment.inspect", "vpc.inspect", "evpn.route", "nve.peer", "risk.list", "risk.evaluate", "diagnose"} {
		t.Run(id, func(t *testing.T) {
			doc, err := r.Call(ctx, "fabric."+id, map[string]any{"collection_id": req.Ref.ID}, nil)
			if err != nil || doc["schema"] != term.OperationSchema {
				t.Fatalf("%v: %v", doc, err)
			}
			b, err := json.Marshal(doc)
			if err != nil || bytes.Contains(b, []byte("192.0.2.")) || bytes.Contains(b, []byte("PRIVATE_VALUE")) {
				t.Fatal("unprojected result", err)
			}
		})
	}
	for _, args := range []map[string]any{{"collection_id": req.Ref.ID, "environment": "other"}, {"collection_id": req.Ref.ID, "vni": 16777215}, {"collection_id": req.Ref.ID, "limit": 101}, {"collection_id": req.Ref.ID, "collect": true}, {}} {
		if _, err := r.Call(ctx, "fabric.diagnose", args, nil); !errors.Is(err, op.ErrArguments) {
			t.Fatalf("%v: %v", args, err)
		}
	}
}
