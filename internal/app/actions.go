package app

import "strings"

// InsightVersion is shared by the CLI, the operation catalog and result validation.
func InsightVersion(id string) int {
	switch strings.TrimPrefix(id, "fabric.") {
	case "object.resolve", "fact.list", "relation.list", "evidence.explain", "endpoint.attachments", "segment.inspect", "vpc.inspect", "evpn.route", "nve.peer", "risk.evaluate", "risk.list", "risk.compare", "diagnose", "change.preview":
		return 2
	}
	return 1
}
