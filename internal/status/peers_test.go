package status

import (
	"net/netip"
	"testing"

	"github.com/gatework/fabric/device"
)

func TestPeerHealthCountsDistinctTargets(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	target := device.NVEPeer{Peer: "192.0.2.2", Up: true}
	sw.State.NVEPeers = []device.NVEPeer{target, target}
	want := map[string]netip.Addr{"a": netip.MustParseAddr(target.Peer), "b": netip.MustParseAddr("192.0.2.3")}
	if got := nvePeers(sw, want, true); got.Up != 1 || got.Total != 2 {
		t.Fatal(got)
	}
}
