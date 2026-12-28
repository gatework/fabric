package operator

import (
	"testing"

	"github.com/gatework/fabric/device"
)

func TestVPCModelKeepsPeerForwardingSeparateFromConsistency(t *testing.T) {
	t.Parallel()
	v := &device.VPCStatus{DomainID: 1, Members: []device.VPCMember{
		{ID: 1, Port: "Po1", ViaPeer: true, ConsistencyNA: true},
		{ID: 2, Port: "Po2", ViaPeer: true, Consistent: true},
		{ID: 3, Port: "Po3", ViaPeer: true},
	}}
	var rows []modelRow
	projectVPC(v, func(row modelRow, ok bool) {
		if !ok {
			t.Fatalf("unexpectedly rejected %+v", row)
		}
		if row.MemberID > 0 {
			rows = append(rows, row)
		}
	})
	if len(rows) != 3 {
		t.Fatalf("expected three local members: %+v", rows)
	}
	for _, row := range rows {
		if row.ViaPeer == nil || !*row.ViaPeer || row.Up == nil || *row.Up || row.ConsistencyApplicable == nil {
			t.Fatalf("lost local state: %+v", row)
		}
	}
	if *rows[0].ConsistencyApplicable || rows[0].Consistent != nil || !*rows[1].ConsistencyApplicable ||
		rows[1].Consistent == nil || !*rows[1].Consistent || rows[2].Consistent == nil || *rows[2].Consistent {
		t.Fatalf("consistency outcomes conflated: %+v", rows)
	}
}
