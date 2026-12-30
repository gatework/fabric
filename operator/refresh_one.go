package operator

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
)

// DeviceReference returns an opaque device alias in the caller's authorized namespace.
func DeviceReference(caller op.Caller, key string) string {
	if len(caller.Key) != 32 || key == "" {
		return ""
	}
	return app.DeviceReference(caller, key)
}

// MatchesDeviceReference compares the full inventory identity and logical view.
// A match does not confer any access to the target.
func MatchesDeviceReference(caller op.Caller, d nd.Device, ref string) bool {
	return ref != "" && DeviceReference(caller, cache.DeviceKey(d, d.Labels["view"])) == ref
}

type oneRequest struct {
	Environment string   `json:"environment"`
	Collection  string   `json:"collection_id"`
	Subject     string   `json:"subject_id"`
	Dimensions  []string `json:"dimension"`
}

type onePublication struct {
	Scope      string   `json:"scope"`
	Source     string   `json:"source_collection_id"`
	Collection string   `json:"collection_id,omitempty"`
	Subject    string   `json:"subject_id"`
	Dimensions []string `json:"dimensions"`
}

func refreshOne(s scope, items []op.Operation) op.Operation {
	type obj = map[string]any
	ref := obj{"type": "string", "minLength": 1, "maxLength": 160, "pattern": "^[a-zA-Z0-9_.:-]+$"}
	fields := obj{"collection_id": ref, "subject_id": ref, "dimension": collectionDimensionSchema()}
	if !s.bound {
		fields["environment"] = obj{"type": "string", "pattern": bootstrap.EnvironmentNamePattern}
	}
	schema := obj{"type": "object", "additionalProperties": false, "properties": fields, "required": []string{"collection_id", "subject_id", "dimension"}}
	item := op.Operation{ID: "fabric.refresh.one", Effect: "collect", Description: "按固定批次的单个设备引用只读补采指定维度，包含配置，发布新批次。请先核对采集预览。", InputSchema: schema, OutputSchema: op.ResultSchemaFor[onePublication]()}
	validate := op.InputValidator(schema)
	var collect op.Operation
	for _, o := range items {
		if o.ID == "fabric.collect" && o.Effect == "collect" {
			collect = o
			break
		}
	}
	registry := sync.OnceValues(func() (*op.Registry, error) { return op.NewRegistry([]op.Operation{collect}) })
	item.Invoke = func(ctx context.Context, args obj) (obj, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		var req oneRequest
		raw, err := json.Marshal(args)
		if err != nil || json.Unmarshal(raw, &req) != nil {
			return nil, op.ErrArguments
		}
		target, err := req.target(ctx, s)
		if err != nil {
			return nil, err
		}
		reg, err := registry()
		if err != nil {
			return nil, err
		}
		return req.collect(ctx, s, target, reg)
	}
	return item
}

func (q *oneRequest) target(ctx context.Context, s scope) (nd.Device, error) {
	caller, ok := op.CallerFrom(ctx)
	allow := op.DeviceAuthorization(ctx)
	if !ok || len(caller.Key) != 32 || caller.Managed && allow == nil {
		return nd.Device{}, op.ErrDenied
	}
	lookup := app.InsightRequest{Environment: q.Environment}
	path, err := insightPath(ctx, s, &lookup)
	if err != nil || lookup.Environment != caller.Environment {
		return nd.Device{}, op.ErrDenied
	}
	q.Environment = lookup.Environment
	ref := environment.CollectionRef{Environment: q.Environment, Module: "fabric", ID: q.Collection}
	keys, err := environment.HandoffKeys(ctx, path, ref)
	if err != nil {
		if ctx.Err() != nil {
			return nd.Device{}, ctx.Err()
		}
		return nd.Device{}, op.ErrDenied
	}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return nd.Device{}, err
		}
		if DeviceReference(caller, key) != q.Subject {
			continue
		}
		m, err := environment.PinnedMember(ctx, path, ref, key)
		if ctx.Err() != nil {
			return nd.Device{}, ctx.Err()
		}
		if err != nil || m.Receipt.IdentityConflict() || !MatchesDeviceReference(caller, m.Device, q.Subject) || allow != nil && !allow("fabric", m.Device.Clone()) {
			break
		}
		return m.Device, nil
	}
	return nd.Device{}, op.ErrDenied
}

// Use the provider behind fabric.refresh. Keep the device authorization bound
// through inventory reload and require the actual dial set to match the batch.
func (q *oneRequest) collect(ctx context.Context, s scope, d nd.Device, reg *op.Registry) (map[string]any, error) {
	type obj = map[string]any
	want := cache.DeviceKey(d, d.Labels["view"])
	allow := op.DeviceAuthorization(ctx)
	ctx = collection.WithTargetGuard(ctx, func(ds []nd.Device) error {
		if len(ds) != 1 || cache.DeviceKey(ds[0], ds[0].Labels["view"]) != want || allow != nil && !allow("fabric", ds[0].Clone()) {
			return op.ErrDenied
		}
		return nil
	})
	q.Dimensions = collectionDimensions(q.Dimensions)
	args := obj{"select": []string{"ip=" + d.Mgmt.String()}, "max-age": "0s", "dimension": q.Dimensions}
	if !s.bound {
		args["environment"] = q.Environment
	}
	ctx, committed := evidence.TrackCollection(ctx, "fabric")
	doc, err := reg.Call(ctx, "fabric.collect", args, op.Grants{"collect": true})
	id := committed()
	if id == "" {
		switch doc["status"] {
		case "invalid":
			return nil, op.ErrArguments
		case "denied":
			return nil, op.ErrDenied
		}
		if err != nil {
			return nil, err
		}
	}
	out := onePublication{Scope: "single_device_only", Source: q.Collection, Collection: id, Subject: q.Subject, Dimensions: q.Dimensions}
	status := "ok"
	issues := []obj{}
	refs := []string{}
	if id == "" {
		status = "partial"
		issues = append(issues, obj{"code": "publication_unconfirmed"})
	} else {
		refs = append(refs, id)
		if err != nil || doc["status"] != "ok" && doc["status"] != "findings" {
			status = "partial"
			issues = append(issues, obj{"code": "collection_incomplete"})
		}
	}
	return obj{"schema": "fabric.refresh.one.v1", "status": status, "result": out, "issues": issues, "next_actions": []obj{}, "evidence": refs}, nil
}
