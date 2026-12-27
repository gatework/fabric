package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/fabric/internal/app"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/store/environment"
)

func TestScopedCollectionPreview(t *testing.T) {
	req := modelRequest(t, "nve_peers", "nve_peers", "Interface Peer-IP State\nnve1 192.0.2.20 Down\n")
	root := replaytest.Publish(t, req)
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.ScanRisk(t.Context(), path, "lab", req.Ref.ID, true); err != nil {
		t.Fatal(err)
	}
	ops := OperationsForEnvironment("lab", t.TempDir())
	i := slices.IndexFunc(ops, func(item op.Operation) bool { return item.ID == "fabric.collect.preview" })
	native := ops[i]
	calls := 0
	native.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		calls++
		targets := []nd.Device{{ID: "leaf1", Mgmt: netip.MustParseAddr("192.0.2.10"), Name: "PRIVATE_VALUE", Platform: "cisco_nxos"}}
		return map[string]any{"status": "ok", "result": map[string]any{"targets": targets}}, ctx.Err()
	}
	// Exercise the suite and the transport applying the projection in order.
	preview := ScopedCollectionPreview(ScopedCollectionPreview(native))
	registry, err := op.NewRegistry([]op.Operation{preview})
	if err != nil {
		t.Fatal(err)
	}
	caller := op.Caller{Environment: "lab", Actor: "reader", TokenID: "one", Managed: true, PolicyDigest: "p", Key: bytes.Repeat([]byte{1}, 32)}
	ctx := op.WithCaller(t.Context(), caller)
	ref := app.DeviceReference(caller, req.DeviceKey)
	pinned := map[string]any{"collection_id": req.Ref.ID, "subject_id": ref, "dimension": []string{"vpc"}}
	selected := map[string]any{"select": []string{"id=leaf1"}, "dimension": []string{"vpc"}}
	if _, err = registry.Call(ctx, native.ID, pinned, nil); !errors.Is(err, op.ErrDenied) {
		t.Fatal("missing managed scope", err)
	}
	ctx = preview.WithDeviceAuthorization(ctx, func(module string, d nd.Device) bool { return module == "fabric" && d.ID == "leaf1" })
	for _, args := range []map[string]any{pinned, selected} {
		doc, err := registry.Call(ctx, native.ID, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(doc["result"])
		if err != nil || bytes.Contains(body, []byte("PRIVATE_VALUE")) || bytes.Contains(body, []byte("192.0.2.")) || !bytes.Contains(body, []byte(ref)) || !bytes.Contains(body, []byte("config")) {
			t.Fatalf("unexpected projection %s %v", body, err)
		}
	}
	for _, args := range []map[string]any{{}, {"subject_id": ref}, {"select": []string{"id=leaf1"}, "collection_id": req.Ref.ID}, {"collection_id": req.Ref.ID, "subject_id": ref, "dimension": []string{"unrecognized"}}} {
		if _, err := registry.Call(ctx, native.ID, args, nil); err == nil {
			t.Fatal("invalid selection accepted")
		}
	}
	if calls != 1 {
		t.Fatal("fixed evidence used live inventory")
	}
}
