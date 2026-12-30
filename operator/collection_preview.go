package operator

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/app"
	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
)

type targetPreview struct {
	Collection string   `json:"collection_id,omitempty"`
	Targets    []string `json:"targets"`
	Dimensions []string `json:"dimensions"`
	Count      int      `json:"count"`
}

// ScopedCollectionPreview projects the native, inventory-bearing preview for
// a linked assistant. An opaque device reference is always resolved against its
// original batch. A selection is an explicit, independent inventory preview.
func ScopedCollectionPreview(native op.Operation) op.Operation {
	if native.ID != "fabric.collect.preview" || native.Effect != "read" {
		return native
	}
	type obj = map[string]any
	props, _ := native.InputSchema["properties"].(obj)
	// The suite may already have projected this declaration before passing
	// it to a transport. Only the projected route accepts pinned subjects.
	if props["subject_id"] != nil && props["collection_id"] != nil {
		return native
	}
	ref := obj{"type": "string", "minLength": 1, "maxLength": 160, "pattern": "^[a-zA-Z0-9_.:-]+$"}
	sel := obj{"type": "array", "minItems": 1, "maxItems": 64, "items": obj{"type": "string", "minLength": 1, "maxLength": 4096}}
	fields := obj{"collection_id": ref, "subject_id": ref, "select": sel, "exclude": sel, "dimension": collectionDimensionSchema()}
	if env, ok := props["environment"]; ok {
		fields["environment"] = env
	}
	item := native
	item.Description = "预览一台固定批次设备或显式选择的清单范围。只返回授权引用、数量及含配置依赖的维度，不采集。"
	item.InputSchema = obj{"type": "object", "additionalProperties": false, "properties": fields, "oneOf": []any{
		obj{"required": []string{"collection_id", "subject_id", "dimension"}, "not": obj{"anyOf": []any{obj{"required": []string{"select"}}, obj{"required": []string{"exclude"}}}}},
		obj{"required": []string{"select"}, "not": obj{"anyOf": []any{obj{"required": []string{"collection_id"}}, obj{"required": []string{"subject_id"}}}}},
	}}
	item.OutputSchema = op.ResultSchemaFor[targetPreview]()
	validate := op.InputValidator(item.InputSchema)
	item.Invoke = func(ctx context.Context, args obj) (obj, error) {
		if err := validate(args); err != nil {
			return nil, err
		}
		caller, ok := op.CallerFrom(ctx)
		if !ok || len(caller.Key) != 32 || caller.Managed && op.DeviceAuthorization(ctx) == nil {
			return nil, op.ErrDenied
		}
		result, err := previewTargets(ctx, native, caller, args)
		if err != nil {
			return nil, err
		}
		result.Count = len(result.Targets)
		status := "ok"
		var issues = []obj{}
		if result.Count == 0 {
			status = "partial"
			issues = append(issues, obj{"code": "target_unavailable"})
		}
		actions := []app.NextAction{}
		if result.Collection != "" && result.Count == 1 {
			next := obj{"subject_id": result.Targets[0], "collection_id": result.Collection, "dimension": result.Dimensions}
			if _, ok := props["environment"]; ok {
				next["environment"] = caller.Environment
			}
			actions = append(actions, app.NextAction{Operation: "fabric.refresh.one", Reason: "single_device_only", Arguments: next, Permissions: []string{"collect"}})
		}
		return obj{"schema": native.ID + ".v1", "status": status, "result": result, "evidence": []string{}, "issues": issues, "next_actions": actions}, nil
	}
	return item.WithResultVersions(1)
}

func collectionDimensionSchema() map[string]any {
	names := collectionDimensions(nil)
	return map[string]any{
		"type": "array", "items": map[string]any{"type": "string", "enum": names},
		"minItems": 1, "maxItems": len(names), "uniqueItems": true,
	}
}

// Preview and refresh use identical ordering and mandatory dependencies.
func collectionDimensions(requested []string) []string {
	dims := device.Dimensions()
	names := make([]string, 0, len(dims))
	for _, dim := range dims {
		if dim == device.DimConfig || len(requested) == 0 || slices.Contains(requested, string(dim)) {
			names = append(names, string(dim))
		}
	}
	return names
}

func previewTargets(ctx context.Context, native op.Operation, caller op.Caller, args map[string]any) (targetPreview, error) {
	var input struct {
		Collection string   `json:"collection_id"`
		Subject    string   `json:"subject_id"`
		Dims       []string `json:"dimension"`
	}
	body, err := json.Marshal(args)
	if err != nil || json.Unmarshal(body, &input) != nil {
		return targetPreview{}, op.ErrArguments
	}
	out := targetPreview{Collection: input.Collection, Targets: []string{}, Dimensions: collectionDimensions(input.Dims)}
	if input.Collection != "" {
		q := app.InsightRequest{Collection: input.Collection, Subject: input.Subject, Kind: "switch", Limit: 1}
		path, err := insightPath(ctx, scope{bound: true, environment: caller.Environment}, &q)
		if err != nil {
			return targetPreview{}, err
		}
		page, err := app.ReadInsight(ctx, path, "object.resolve", q)
		if err != nil {
			return targetPreview{}, err
		}
		if len(page.Objects) == 1 && page.Objects[0].ID == input.Subject {
			out.Targets = append(out.Targets, input.Subject)
		}
		return out, nil
	}
	doc, err := native.Invoke(ctx, args)
	if err != nil {
		return targetPreview{}, err
	}
	if doc["status"] != "ok" {
		return out, nil
	}
	var selected struct {
		Targets []nd.Device `json:"targets"`
	}
	body, err = json.Marshal(doc["result"])
	if err != nil || json.Unmarshal(body, &selected) != nil {
		return targetPreview{}, op.ErrResult
	}
	if len(selected.Targets) > 64 {
		return targetPreview{}, op.ErrArguments
	}
	allow := op.DeviceAuthorization(ctx)
	for _, d := range selected.Targets {
		if allow != nil && !allow("fabric", d.Clone()) {
			return targetPreview{}, op.ErrDenied
		}
		out.Targets = append(out.Targets, app.DeviceReference(caller, cache.DeviceKey(d, d.Labels["view"])))
	}
	return out, nil
}
