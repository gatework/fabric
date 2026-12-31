package operator

import native "github.com/gatework/netops/v2/operator"

// managedAccess records the reviewed side effects and supported resource bounds.
func managedAccess(ops []native.Operation) []native.Operation {
	return native.DeclareAccess(ops, []native.AccessGroup{
		{Effect: "collect", Permission: "collect", Scope: "device_filter", Names: "refresh.one workflow.refresh"},
		{Effect: "read", Permission: "read", Scope: "device_filter", Names: "reference.list baseline.evaluate baseline.explain intent.drift region.evaluate capacity.inspect bgp.peer ospf.neighbor interface.inspect portchannel.inspect path.trace maintenance.assess risk.explain risk.recheck evidence.gaps collection.quality retry.review"},
		{Effect: "collect", Permission: "collect", Scope: "observation", Names: "refresh"},
		{Effect: "collect", Permission: "collect", Scope: "environment", Names: "cache.import collect"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "change.apply settings.import"},
		{Effect: "plan", Permission: "plan", Scope: "environment", Names: "change.plan_preview"},
		{Effect: "plan+save", Permission: "plan+save", Scope: "environment", Names: "change.plan"},
		{Effect: "plan+save", Permission: "plan+save", Scope: "environment", Names: "adopt baseline.derive switch.day0 template"},
		{Effect: "plan+save", Permission: "plan+save", Scope: "environment", Names: "assign.save network.add.save network.remove.save port.release.save switch.add.save switch.remove.save tenant.add.save"},
		{Effect: "read", Permission: "read", Scope: "device_filter", Names: "workflow workflow.refresh.preview patrol review endpoint.lookup peers.inspect gateway.inspect route.receipts route.lookup object.resolve fact.list relation.list evidence.explain endpoint.attachments segment.inspect vpc.inspect evpn.route nve.peer risk.evaluate risk.list risk.compare diagnose collections collect.preview"},
		{Effect: "plan", Permission: "plan", Scope: "device_filter", Names: "change.preview"},
		{Effect: "read", Permission: "read", Scope: "environment", Names: "current members model reproject assign cache.status capacity check diff impact locate network.add network.remove path port.free port.release snapshot.list status switch.add switch.remove switch.show template.list tenant.add topology"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "backup cache.import.preview change.show parse settings.import.preview settings.show settings.validate snapshot.show"},
		{Effect: "verify", Permission: "verify", Scope: "receipt", Names: "change.verify"},
		{Effect: "verify+plan+save", Permission: "verify+plan+save", Scope: "environment", Names: "change.rollback_plan"},
	})
}
