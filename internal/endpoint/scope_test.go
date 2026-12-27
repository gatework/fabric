package endpoint_test

import (
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/netops/v2/evidence"
)

func TestScopedLookupSeparatesReusedAddresses(t *testing.T) {
	t.Parallel()
	const ip = "192.0.2.10"
	var regions []endpoint.Region
	for i, name := range []string{"red", "blue"} {
		sw := &device.Switch{Name: name, Config: device.NewConfig()}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACIPs, evidence.StatusComplete)
		sw.Config.VLANs[10] = device.VLAN{VNI: fabric.VNI(10100 + i)}
		sw.Config.Interfaces["Vlan10"] = device.Interface{VRF: name}
		sw.State.MACIPs = []device.MACIPRoute{{Topology: "10", MAC: fabric.MAC([]string{"0200.0000.0001", "0200.0000.0002"}[i]), IP: ip, Producer: "Local", NextHops: []string{"Ethernet1/1"}}}
		regions = append(regions, endpoint.Region{Name: "campus", Switches: []*device.Switch{sw}})
	}
	x := endpoint.Build(regions)
	if got := x.Lookup(ip); got.Status != "ambiguous" {
		t.Fatalf("unscoped: %+v", got)
	}
	if got := x.LookupScoped(ip, endpoint.Scope{VRF: "blue", Region: "campus", VLAN: 10, VNI: 10101}); len(got.MACs) != 1 || len(got.Attached) != 1 || got.Attached[0].Switch != "blue" || len(got.Remote) > 0 {
		t.Fatalf("blue: %+v", got)
	}
	if got := x.LookupScoped(ip, endpoint.Scope{VRF: "blue", VNI: 10100}); len(got.MACs) != 0 {
		t.Fatalf("crossed scopes: %+v", got)
	}
}

func TestRepeatedHostnamesKeepRegionalCoverage(t *testing.T) {
	t.Parallel()
	dark, observed := &device.Switch{Name: "leaf"}, &device.Switch{Name: "leaf"}
	observed.Coverage = observed.Coverage.With(device.DimMACIPs, evidence.StatusComplete)
	x := endpoint.Build([]endpoint.Region{{Name: "a", Switches: []*device.Switch{dark}}, {Name: "b", Switches: []*device.Switch{observed}}})
	for region, want := range map[string]string{"a": "incomplete", "b": "not_found"} {
		if got := x.LookupScoped("192.0.2.10", endpoint.Scope{Region: region}); got.Status != want {
			t.Fatalf("region %s %+v", region, got)
		}
	}
}

func TestDualHomeRequiresTwoActiveLegsOfOneVPC(t *testing.T) {
	t.Parallel()
	const mac = "0200.0000.0001"
	leaf := func(name string) *device.Switch {
		sw := &device.Switch{Name: name, Config: device.NewConfig()}
		for _, d := range []evidence.Dimension{device.DimConfig, device.DimMACs, device.DimVPC, device.DimPortChannels} {
			sw.Coverage = sw.Coverage.With(d, evidence.StatusComplete)
		}
		sw.Config.VLANs[100] = device.VLAN{VNI: 10100}
		sw.Config.VPC = &device.VPCDomain{ID: 7, VirtualPeerLink: "192.0.2.1"}
		sw.Config.Interfaces["port-channel10"] = device.Interface{Kind: device.KindPortChannel, VPC: 10, Mode: fabric.PortTrunk, Layer2: true}
		sw.State.MACs = []device.MACEntry{{VLAN: 100, MAC: mac, Port: "Eth1/1"}}
		sw.State.PortChannels = []device.PortChannel{{Name: "Po10", Up: true, Members: []device.PortChannelMember{{Port: "Eth1/1", Bundled: true}}}}
		sw.State.VPC = &device.VPCStatus{DomainID: 7, PeerOK: true, KeepaliveOK: true, VirtualPeerLink: true, ConsistencyOK: true, PerVLANConsistent: true, Type2Consistent: true, Members: []device.VPCMember{{ID: 10, Port: "Po10", Up: true, Consistent: true, VLANs: "100-101"}}}
		return sw
	}
	for _, tc := range []struct {
		name, want string
		change     func(*device.Switch)
	}{
		{"both active", "dual_homed", func(s *device.Switch) { s.State.MACs[0].Port = "Po10" }},
		{"orphan", "conflict", func(s *device.Switch) { s.State.MACs[0].Port = "Eth1/5" }},
		{"wrong member", "conflict", func(s *device.Switch) { s.State.VPC.Members[0].ID = 12 }},
		{"inactive vlan", "conflict", func(s *device.Switch) { s.State.VPC.Members[0].VLANs = "101" }},
		{"missing vlan list", "incomplete", func(s *device.Switch) { s.State.VPC.Members[0].VLANs = "" }},
		{"wrong domain", "conflict", func(s *device.Switch) { s.Config.VPC.ID = 9; s.State.VPC.DomainID = 9 }},
		{"partial vpc", "incomplete", func(s *device.Switch) { s.Coverage = s.Coverage.With(device.DimVPC, evidence.StatusPartial) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := leaf("a"), leaf("b")
			tc.change(b)
			r := endpoint.Region{Name: "campus", Switches: []*device.Switch{a, b}, Peers: map[string]string{"a": "b", "b": "a"}, ExpectedDomains: map[string]int{"a": 7, "b": 7}}
			got := endpoint.Build([]endpoint.Region{r}).Lookup(mac)
			if got.Status != tc.want {
				t.Fatalf("expected %s, got %+v", tc.want, got)
			}
		})
	}
}
