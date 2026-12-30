package cli

import (
	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
)

// Both typed and numbered selections pin the shown batch. A resolved path
// endpoint can be carried forward by its projected ID instead of its address.
func workflowSelection(q app.WorkflowRequest, w app.WorkflowResult, id string) app.WorkflowRequest {
	q.Task, q.Collection = w.Task, w.Collection
	q.Cursor, q.RefreshCursor, q.AccessCursor = "", "", ""
	if w.Verification.Previous != "" {
		q.Previous = w.Verification.Previous
	}
	if w.Choose == "source" {
		q.Source, q.SourceID = "", id
		if w.Scope.Target != "" {
			q.Target, q.TargetID = "", w.Scope.Target
		}
	} else {
		q.Target, q.TargetID = "", id
		if w.Scope.Source != "" {
			q.Source, q.SourceID = "", w.Scope.Source
		}
	}
	return q
}

func workflowChoiceCommand(cmd *cobra.Command, w app.WorkflowResult, q app.WorkflowRequest, id string) string {
	q = workflowSelection(q, w, id)
	// Do not print a raw address recovered from a private context reference.
	// A standalone renderer also has only the public projection of the query.
	if cmd == nil || cmd.Flags().Changed("context-ref") {
		q.Source, q.Target = "", ""
	}
	if q.Task == "path" && (q.SourceID == "" && q.Source == "" || q.TargetID == "" && q.Target == "") {
		return ""
	}
	args := map[string]any{"task": q.Task, "collection_id": q.Collection}
	for key, value := range map[string]string{
		"source": q.Source, "target": q.Target, "source_id": q.SourceID, "target_id": q.TargetID,
		"region": q.Region, "vrf": q.VRF, "previous_collection_id": q.Previous,
	} {
		if value != "" {
			args[key] = value
		}
	}
	for key, value := range map[string]int{"vlan": q.VLAN, "vni": q.VNI, "limit": q.Limit} {
		if value > 0 {
			args[key] = value
		}
	}
	return workflowFollowUp(cmd, w.Scope, "fabric.workflow", args)
}
