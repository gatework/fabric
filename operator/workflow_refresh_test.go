package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/store/environment"
)

func TestWorkflowRefreshOperations(t *testing.T) {
	type obj = map[string]any
	req := defaultRequest(t)
	root := replaytest.Publish(t, req)
	path, err := environment.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = app.ScanRisk(t.Context(), path, "lab", req.Ref.ID, true); err != nil {
		t.Fatal(err)
	}
	items := OperationsForEnvironment("lab", t.TempDir())
	i := slices.IndexFunc(items, func(o op.Operation) bool { return o.ID == "fabric.collect" })
	calls := 0
	items[i].OutputSchema = obj{"type": "object"}
	items[i].Invoke = func(ctx context.Context, args obj) (obj, error) {
		calls++
		selection, _ := args["select"].([]string)
		dims, _ := args["dimension"].([]string)
		if !slices.Equal(selection, []string{"ip=192.0.2.10"}) || args["max-age"] != "0s" || len(dims) != 3 || len(args) != 3 {
			t.Fatalf("unexpected scope %v", args)
		}
		if err := collection.ValidateTargets(ctx, []nd.Device{req.Member.Device}); err != nil {
			return nil, err
		}
		return obj{"status": "ok", "result": obj{"collection_id": "uncommitted"}}, nil
	}
	bound := scope{bound: true, environment: "lab"}
	preview := workflowRefreshOperation(bound, items, false).WithResultVersions(1)
	submit := workflowRefreshOperation(bound, items, true).WithResultVersions(1)
	registry, err := op.NewRegistry([]op.Operation{preview, submit})
	if err != nil {
		t.Fatal(err)
	}
	caller := op.Caller{Environment: "lab", Actor: "reader", TokenID: "one", Managed: true, PolicyDigest: "p", Key: bytes.Repeat([]byte{1}, 32)}
	ctx := op.WithCaller(t.Context(), caller)
	ctx = preview.WithDeviceAuthorization(ctx, func(module string, d nd.Device) bool { return module == "fabric" && d.ID == "leaf1" })
	args := obj{"task": "gateway", "collection_id": req.Ref.ID}
	doc, err := registry.Call(ctx, preview.ID, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	var p app.WorkflowRefresh
	raw, err := json.Marshal(doc["result"])
	if err != nil || json.Unmarshal(raw, &p) != nil || p.TargetCount != 1 || bytes.Contains(raw, []byte("192.0.2.")) || bytes.Contains(raw, []byte("PRIVATE_VALUE")) {
		t.Fatalf("preview %s %v", raw, err)
	}
	launch := obj{"context_ref": p.ContextRef, "digest": p.Digest}
	ids, dims, err := WorkflowRefreshSelection(ctx, launch)
	if err != nil || !slices.Equal(ids, p.Targets) || !slices.Equal(dims, p.Dimensions) {
		t.Fatal(ids, dims, err)
	}
	if _, err = registry.Call(ctx, submit.ID, launch, nil); !errors.Is(err, op.ErrDenied) {
		t.Fatal("required collect", err)
	}
	denied := submit.WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	if _, _, err = WorkflowRefreshSelection(denied, launch); !errors.Is(err, op.ErrDenied) {
		t.Fatal("lost device authorization", err)
	}
	if calls != 0 {
		t.Fatal("unexpected dispatch")
	}
	doc, err = registry.Call(ctx, submit.ID, launch, op.Grants{"collect": true})
	if err != nil || calls != 1 || doc["status"] != "partial" {
		t.Fatalf("missing publication %+v calls=%d err=%v", doc, calls, err)
	}
}
