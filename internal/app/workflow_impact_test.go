package app

import (
	"fmt"
	"slices"
	"testing"

	"github.com/gatework/fabric/internal/maintenance"
	op "github.com/gatework/netops/v2/operator"
)

func TestWorkflowImpactAllAttachments(t *testing.T) {
	t.Parallel()
	c, _ := op.CallerFrom(testCaller(t, "reviewer", true))
	r := reader{caller: c, operation: "impact", refreshGaps: make(map[string][]string)}
	report := maintenance.Report{}
	for i := 1; i < 10; i++ {
		report.SingleHomed = append(report.SingleHomed, maintenance.Port{Name: fmt.Sprintf("Ethernet1/%d", i)})
	}
	addresses := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}
	report.DualHomed = []maintenance.Port{{Name: "port-channel9", IPs: addresses, MACs: []string{"hidden"}}}
	r.recordImpact(report)
	q := WorkflowRequest{Task: "impact", Limit: 20}
	var first, second WorkflowResult
	if err := first.pageImpact(&r, q); err != nil || first.AccessTotal != 10 || first.AccessFirst != 1 || first.AccessLast != 8 || first.AccessCursor == "" {
		t.Fatalf("first page %v %+v", err, first)
	}
	q.AccessCursor = first.AccessCursor
	if err := second.pageImpact(&r, q); err != nil || second.AccessCursor != "" || second.AccessFirst != 9 || second.AccessLast != 10 || len(second.Access) != 3 {
		t.Fatalf("continuation %v %+v", err, second)
	}
	a, b := second.Access[1], second.Access[2]
	if a.Port != "port-channel9" || !a.More || b.More || b.Offset != 1 || len(a.MACs)+len(b.MACs) != 0 || !slices.Equal(append(a.IPs, b.IPs...), addresses) {
		t.Fatalf("incorrect address projection %v", second.Access)
	}
	q.AccessCursor = r.cursor(8)
	if err := first.pageImpact(&r, q); err == nil {
		t.Fatal("accepted a row cursor for access")
	}
}
