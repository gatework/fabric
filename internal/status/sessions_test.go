package status

import (
	"testing"

	"github.com/gatework/fabric/device"
)

func TestDuplicatePeerRowsAreNotRedundancy(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	sw.State.BGP.Neighbors = []device.BGPNeighbor{{Address: "192.0.2.1", Established: true}, {Address: "192.0.2.1", Established: true}}
	got := sessionsTo(sw, map[string]bool{"192.0.2.1": true, "192.0.2.2": true}, 2, true)
	if got.Up != 1 || got.Total != 2 {
		t.Fatalf("%+v", got)
	}
}
