package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
)

func TestRefreshOne(t *testing.T) {
	type obj = map[string]any
	req := modelRequest(t, "nve_peers", "nve_peers", "Interface Peer-IP State\nnve1 192.0.2.20 Down\n")
	replaytest.Publish(t, req)
	items := OperationsForEnvironment("lab", t.TempDir())
	i := slices.IndexFunc(items, func(o op.Operation) bool { return o.ID == "fabric.collect" })
	parentGuard := errors.New("caller guard failed")
	calls := 0
	status, publish := "ok", true
	items[i].OutputSchema = obj{"type": "object"}
	items[i].Invoke = func(ctx context.Context, args obj) (obj, error) {
		calls++
		selection, _ := args["select"].([]string)
		dimensions, _ := args["dimension"].([]string)
		if !slices.Equal(selection, []string{"ip=192.0.2.10"}) || !slices.Equal(dimensions, []string{"configuration", "vpc"}) || args["max-age"] != "0s" || len(args) != 3 {
			t.Fatalf("unexpected native request %v", args)
		}
		d := req.Member.Device
		if err := collection.ValidateTargets(ctx, []nd.Device{d}); err != nil {
			return nil, err
		}
		replacement := d.Clone()
		replacement.ID = "replacement"
		view := d.Clone()
		view.Labels = map[string]string{"view": "new"}
		for _, actual := range [][]nd.Device{{d, d}, {replacement}, {view}} {
			if err := collection.ValidateTargets(ctx, actual); !errors.Is(err, op.ErrDenied) {
				t.Fatalf("inventory drift allowed %v", err)
			}
		}
		if publish {
			evidence.Published(ctx, "fabric", "collection_id", "fresh")
		}
		return obj{"status": status, "result": obj{"untrusted": "PRIVATE_VALUE"}}, nil
	}
	item := refreshOne(scope{bound: true, environment: "lab"}, items).WithResultVersions(1)
	reg, err := op.NewRegistry([]op.Operation{item})
	if err != nil {
		t.Fatal(err)
	}
	caller := op.Caller{Environment: "lab", Actor: "reader", TokenID: "one", Managed: true, PolicyDigest: "p", Key: bytes.Repeat([]byte{1}, 32)}
	ctx := op.WithCaller(t.Context(), caller)
	ref := DeviceReference(caller, req.DeviceKey)
	args := obj{"collection_id": req.Ref.ID, "subject_id": ref, "dimension": []string{"vpc"}}
	grants := op.Grants{"collect": true}
	allow := func(module string, d nd.Device) bool { return module == "fabric" && d.ID == "leaf1" }
	denied := item.WithDeviceAuthorization(ctx, func(string, nd.Device) bool { return false })
	for _, scope := range []context.Context{t.Context(), ctx, denied} {
		if _, err := reg.Call(scope, item.ID, args, grants); !errors.Is(err, op.ErrDenied) {
			t.Fatal("missing managed scope", err)
		}
	}
	ctx = item.WithDeviceAuthorization(ctx, allow)
	if _, err := reg.Call(ctx, item.ID, args, nil); !errors.Is(err, op.ErrDenied) {
		t.Fatal("missing grant", err)
	}
	for _, invalid := range []obj{
		{"collection_id": req.Ref.ID, "subject_id": ref},
		{"collection_id": req.Ref.ID, "subject_id": ref, "dimension": []string{"vpc", "vpc"}},
		{"collection_id": req.Ref.ID, "subject_id": ref, "dimension": []string{"no_such_table"}},
		{"collection_id": req.Ref.ID, "subject_id": ref, "dimension": []string{"configuration"}, "select": []string{"id=leaf1"}},
		{"collection_id": "wrong", "subject_id": ref, "dimension": []string{"configuration"}},
		{"collection_id": req.Ref.ID, "subject_id": "wrong", "dimension": []string{"configuration"}},
	} {
		if _, err := reg.Call(ctx, item.ID, invalid, grants); err == nil {
			t.Fatal("invalid request allowed")
		}
	}
	if calls != 0 {
		t.Fatal("ran collector without scope")
	}
	blocked := collection.WithTargetGuard(ctx, func([]nd.Device) error { return parentGuard })
	if _, err := reg.Call(blocked, item.ID, args, grants); !errors.Is(err, parentGuard) {
		t.Fatal("guard was displaced", err)
	}
	status, publish = "denied", false
	if _, err := reg.Call(ctx, item.ID, args, grants); !errors.Is(err, op.ErrDenied) {
		t.Fatal("collector denial reported as a partial success", err)
	}
	for _, tt := range []struct {
		status    string
		published bool
		want      string
	}{{"ok", true, "ok"}, {"partial", true, "partial"}, {"ok", false, "partial"}} {
		status, publish = tt.status, tt.published
		if tt.status == "partial" {
			args["dimension"] = []string{"vpc", "configuration"}
		}
		doc, err := reg.Call(ctx, item.ID, args, grants)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(doc)
		if err != nil || doc["status"] != tt.want || bytes.Contains(b, []byte("PRIVATE_VALUE")) || bytes.Contains(b, []byte("192.0.2.")) || !bytes.Contains(b, []byte(ref)) || !bytes.Contains(b, []byte("configuration")) || bytes.Contains(b, []byte(`"fresh"`)) != publish {
			t.Fatalf("unexpected projection %s %v", b, err)
		}
	}
}
