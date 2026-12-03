// Package operator exposes the fabric operator tasks to linked clients.
package operator

import (
	domain "github.com/gatework/fabric/internal/cli"
	op "github.com/gatework/netops/operator"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	return op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "backup", Effect: "read", Flags: "snapshot fail-on"},
		{Path: "port.free", Effect: "read", Flags: "snapshot switch"},
		{Path: "cache.status", Effect: "read"},
		{Path: "status", Effect: "read", Flags: "region detail fail-on snapshot"},
		{Path: "locate", Effect: "read", Operands: "target", Flags: "region snapshot"},
		{Path: "path", Effect: "read", Operands: "source destination", Flags: "detail snapshot"},
		{Path: "check", Effect: "read", Flags: "fail-on snapshot"},
		{Path: "capacity", Effect: "read", Flags: "detail snapshot"},
		{Path: "topology", Effect: "read", Flags: "detail snapshot"},
		{Path: "switch.show", Effect: "read", Operands: "target", Flags: "snapshot"},
		{Path: "impact", Effect: "read", Operands: "target", Flags: "snapshot"},
		{Path: "diff", Effect: "read", Flags: "from snapshot", Required: "from"},
		{Path: "collect", Effect: "collect", Flags: "configured-members dry-run max-age"},
		{Path: "change", Effect: "plan", Action: "plan", Flags: "region switch snapshot"},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Effect: "read", Action: "show"},
		{Path: "change", Effect: "operator_cli", Action: "apply"},
		{Path: "change", Effect: "verify", Action: "verify"},
	})
}
