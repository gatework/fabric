package reach

import (
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/evidence"
)

func TestIncompleteNVEPeerCoverageCannotEstablishFailure(t *testing.T) {
	t.Parallel()
	var h hops
	sw := &device.Switch{}
	sw.Coverage = sw.Coverage.With(device.DimNVEPeers, evidence.StatusPartial)
	h.nvePeer("forward", sw, "192.0.2.2")
	if len(h.list) != 1 || h.list[0].Verdict != topology.VerdictUnknown {
		t.Fatal(h.list)
	}
}

func TestRouteScopeUsesBothRegionAndVRF(t *testing.T) {
	t.Parallel()
	dst := End{MAC: "0200.0000.0001", IP: "192.0.2.10", VNI: 10100, VRF: "blue"}
	src := End{Region: "west", Switch: "leaf"}
	leaf := func(region, vrf string) *device.Switch {
		s := &device.Switch{Region: region, Name: src.Switch, Config: device.NewConfig()}
		s.Coverage = s.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACIPs, evidence.StatusComplete)
		s.Config.VLANs[100] = device.VLAN{VNI: dst.VNI}
		s.Config.Interfaces["Vlan100"] = device.Interface{VRF: vrf}
		s.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: dst.MAC, IP: dst.IP, Producer: "BGP", NextHops: []string{"192.0.2.2"}}}
		return s
	}
	west, east := leaf("west", "red"), leaf("east", "blue")
	regions := []endpoint.Region{{Name: "west", Switches: []*device.Switch{west}}, {Name: "east", Switches: []*device.Switch{east}}}
	f := Fabric{Index: endpoint.Build(regions), Switches: []*device.Switch{east, west}}
	if f.switchOf("west", "leaf") != west || f.switchOf("east", "leaf") != east {
		t.Fatal("switch selection lost region")
	}
	if routes, _ := f.routes(src, dst, device.DimMACIPs); len(routes) != 0 {
		t.Fatalf("accepted out-of-scope routes %+v", routes)
	}
	dst.VRF = "red"
	if routes, unknown := f.routes(src, dst, device.DimMACIPs); len(routes) != 1 || unknown || routes[0].Region != "west" {
		t.Fatalf("lost valid route %+v, unknown %v", routes, unknown)
	}
	delete(west.Config.Interfaces, "Vlan100")
	f.Index = endpoint.Build(regions)
	if routes, unknown := f.routes(src, dst, device.DimMACIPs); len(routes) != 0 || !unknown {
		t.Fatalf("accepted unscoped route %+v, unknown %v", routes, unknown)
	}
}

func TestEndPreservesReconciledDefaultVRF(t *testing.T) {
	t.Parallel()
	s := &device.Switch{Region: "west", Name: "leaf", Config: device.NewConfig()}
	s.Config.VLANs[100] = device.VLAN{VNI: 10100}
	s.Config.Interfaces["Vlan100"] = device.Interface{}
	s.Coverage = s.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACs, evidence.StatusComplete)
	s.State.MACs = []device.MACEntry{{VLAN: 100, MAC: "0200.0000.0001", Port: "Eth1/5"}}
	f := Fabric{Index: endpoint.Build([]endpoint.Region{{Name: s.Region, Switches: []*device.Switch{s}}}), Switches: []*device.Switch{s}}
	ends, err := f.attachments("0200.0000.0001", endpoint.Scope{Region: s.Region, VRF: "default", VLAN: 100, VNI: 10100})
	if err != nil || len(ends) != 1 || ends[0].VRF != "default" {
		t.Fatalf("lost normalized VRF %+v, %v", ends, err)
	}
}
