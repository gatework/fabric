package netconnector_test

import (
	"testing"

	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
)

func TestCollectOneIPv4Route(t *testing.T) {
	t.Parallel()
	const target = "192.0.2.2"
	cmd, err := nxos.IPRouteCommand(target, "blue")
	if err != nil {
		t.Fatal(err)
	}
	dial, d := scriptedLeaf(t, reply(nxos.RunningConfig, "hostname leaf\r\ninterface mgmt0\r\n  ip address 127.0.0.1/8\r\n"), reply(cmd, "IP Route Table for VRF \"blue\"\r\n192.0.2.0/24, ubest/mbest: 1/0\r\n  *via 203.0.113.2, Eth1/2, [110/10], 3h, ospf-1\r\n"))
	raw, opErr, closeErr := netconnector.New(dial, d).CollectRoute(t.Context(), target, "blue")
	if opErr != nil || closeErr != nil || len(raw.Outputs) != 2 {
		t.Fatalf("expected two commands: %v %v (%d)", opErr, closeErr, len(raw.Outputs))
	}
	for _, o := range raw.Outputs {
		if o.Identity != cache.IdentityMatched || o.CollectionID == "" {
			t.Fatal("missing command witness")
		}
	}
	route, err := nxos.ParseIPRoute(nxos.Text(t.Context(), raw.Outputs[1]), target, "blue")
	if err != nil || len(route.NextHops) != 1 {
		t.Fatalf("point response: %+v %v", route, err)
	}
}

func TestCollectRouteRequiresConfigurationIdentity(t *testing.T) {
	t.Parallel()
	dial, d := scriptedLeaf(t, reply(nxos.RunningConfig, "hostname leaf\r\n"))
	raw, opErr, _ := netconnector.New(dial, d).CollectRoute(t.Context(), "192.0.2.2", "blue")
	if opErr == nil || len(raw.Outputs) > 1 {
		t.Fatal("asked for a route without loopback identity proof")
	}
}
