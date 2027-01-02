package app

import (
	"strings"

	"github.com/gatework/netops/v2/bootstrap"
)

// InsightInput defines the fields and required arguments for both frontends.
func InsightInput(action string, bound bool) map[string]any {
	identifier := obj{"type": "string", "minLength": 1, "maxLength": 160, "pattern": "^[a-zA-Z0-9_.:-]+$"}
	fields := obj{"collection_id": identifier, "limit": obj{"type": "integer", "minimum": 1, "maximum": 100}, "cursor": identifier, "subject_id": identifier, "region": identifier, "vrf": identifier, "vlan": obj{"type": "integer", "minimum": 1, "maximum": 4094}, "vni": obj{"type": "integer", "minimum": 1, "maximum": 16777214}}
	required := []string{"collection_id"}
	switch action {
	case "endpoint.lookup":
		return endpointInput(fields, required, bound, identifier)
	case "route.lookup", "route.receipts", "peers.inspect", "gateway.inspect":
		return taskInput(action, fields, required, bound, identifier)
	case "object.resolve":
		fields["kind"] = identifier
		for _, k := range []string{"ip", "mac", "name"} {
			fields[k] = obj{"type": "string", "minLength": 1, "maxLength": 253}
		}
	case "fact.list":
		fields["attribute"] = identifier
		fields["fields"] = obj{"type": "array", "items": identifier, "minItems": 1, "maxItems": 16, "uniqueItems": true}
	case "relation.list":
		fields["predicate"] = identifier
	case "risk.list", "risk.evaluate", "diagnose":
		fields["evaluation_id"] = identifier
		fields["rule_id"] = identifier
		if action == "diagnose" {
			fields["scenario"] = obj{"type": "string", "enum": []string{"endpoint", "segment", "overlay", "connectivity", "vpc", "maintenance"}}
		}
		fields["severity"] = obj{"type": "string", "enum": []string{"low", "medium", "high", "critical"}}
	case "evidence.explain":
		fields = obj{"collection_id": identifier, "evidence_id": identifier}
		required = append(required, "evidence_id")
	case "reference.list":
		fields = obj{"collection_id": identifier}
	case "baseline.evaluate", "baseline.explain", "intent.drift", "maintenance.assess", "region.evaluate", "path.trace", "collection.quality", "retry.review", "evidence.gaps":
		fields, required = reviewInput(action, identifier, fields["limit"])
	case "risk.explain":
		fields["rule_id"] = identifier
		fields["evaluation_id"] = identifier
		required = append(required, "subject_id", "rule_id")
	case "risk.compare", "risk.recheck":
		delete(fields, "collection_id")
		fields["before"], fields["after"] = identifier, identifier
		required = []string{"before", "after"}
		if action == "risk.recheck" {
			fields["rule_id"] = identifier
			required = append(required, "subject_id", "rule_id")
		}
	case "change.preview":
		fields = obj{"collection_id": identifier, "source_id": identifier, "target_id": identifier, "change": obj{"type": "string", "enum": []string{"svi_gateway_add", "vlan_vni_add"}}, "vni": fields["vni"]}
		required = append(required, "source_id", "target_id", "change", "vni")
	}
	return inputSchema(fields, required, bound)
}

type obj = map[string]any

func endpointInput(fields obj, required []string, bound bool, identifier obj) obj {
	fields["ip"], fields["mac"] = identifier, identifier
	schema := inputSchema(fields, required, bound)
	schema["anyOf"] = []any{obj{"required": []string{"ip"}}, obj{"required": []string{"mac"}}}
	return schema
}

func reviewInput(action string, identifier obj, limit any) (obj, []string) {
	fields := obj{"collection_id": identifier, "limit": limit, "cursor": identifier}
	required := []string{"collection_id"}
	switch action {
	case "collection.quality":
	case "retry.review":
		fields["previous_collection_id"] = identifier
		required = append(required, "previous_collection_id")
	case "region.evaluate":
		fields["region"], fields["previous_collection_id"], fields["rule_id"] = identifier, identifier, identifier
		required = append(required, "region")
	case "path.trace":
		fields["source_id"], fields["target_id"] = identifier, identifier
		required = append(required, "source_id", "target_id")
	case "evidence.gaps":
		fields["subject_id"], fields["region"] = identifier, identifier
	default:
		fields["subject_id"] = identifier
		required = append(required, "subject_id")
		if action == "baseline.explain" {
			fields["attribute"] = obj{"type": "string", "minLength": 1, "maxLength": 160}
		}
	}
	return fields, required
}

func inputSchema(fields obj, required []string, bound bool) obj {
	if !bound {
		fields["environment"] = obj{"type": "string", "pattern": bootstrap.EnvironmentNamePattern}
	}
	schema := obj{"type": "object", "properties": fields, "required": required, "additionalProperties": false}
	var exclusions []any
	for _, pair := range []string{"ip,mac", "ip,name", "mac,name", "attribute,fields", "scenario,rule_id"} {
		a, b, _ := strings.Cut(pair, ",")
		if fields[a] != nil && fields[b] != nil {
			exclusions = append(exclusions, obj{"required": []string{a, b}})
		}
	}
	if len(exclusions) > 0 {
		schema["not"] = obj{"anyOf": exclusions}
	}
	return schema
}

func taskInput(action string, fields obj, required []string, bound bool, identifier obj) obj {
	switch action {
	case "route.lookup", "route.receipts":
		fields = obj{"collection_id": identifier, "vrf": identifier, "ip": identifier, "region": identifier, "limit": fields["limit"], "cursor": identifier}
		if action == "route.receipts" {
			delete(fields, "collection_id")
			required = nil
		}
		required = append(required, "ip", "vrf")
	case "peers.inspect":
		fields = obj{"subject_id": identifier, "collection_id": identifier, "region": identifier, "limit": fields["limit"], "cursor": identifier}
		fields["layer"] = obj{"type": "string", "enum": []string{"underlay", "overlay"}}
		fields["protocol"] = obj{"type": "string", "enum": []string{"lldp", "cdp", "ospf", "bgp", "nve", "vpc"}}
		fallthrough
	case "gateway.inspect":
		fields["issues"], fields["failures_only"] = obj{"type": "boolean"}, obj{"type": "boolean"}

	}
	return inputSchema(fields, required, bound)
}
