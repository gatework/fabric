package endpoint_test

import (
	"slices"
	"strings"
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
		sw.Config.VPC = &device.VPCDomain{ID: 7, VirtualPeerLink: "192.0.2.1", VirtualPeerLinkSource: "192.0.2.2"}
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
		{"wrong remote address", "conflict", func(s *device.Switch) { s.Config.VPC.VirtualPeerLinkSource = "192.0.2.99" }},
		{"both active", "dual_homed", func(s *device.Switch) { s.State.MACs[0].Port = "Po10" }},
		{"orphan", "conflict", func(s *device.Switch) { s.State.MACs[0].Port = "Eth1/5" }},
		{"wrong member", "conflict", func(s *device.Switch) { s.State.VPC.Members[0].ID = 12 }},
		{"unrelated missing member", "incomplete", func(s *device.Switch) {
			s.Config.Interfaces["port-channel11"] = device.Interface{VPC: 11}
		}},
		{"duplicate runtime port", "conflict", func(s *device.Switch) {
			s.State.VPC.Members = append(s.State.VPC.Members, device.VPCMember{ID: 11, Port: "Po10", Up: true, Consistent: true})
		}},
		{"inactive vlan", "conflict", func(s *device.Switch) { s.State.VPC.Members[0].VLANs = "101" }},
		{"missing vlan list", "incomplete", func(s *device.Switch) { s.State.VPC.Members[0].VLANs = "" }},
		{"wrong domain", "conflict", func(s *device.Switch) { s.Config.VPC.ID = 9; s.State.VPC.DomainID = 9 }},
		{"missing virtual endpoints", "incomplete", func(s *device.Switch) { s.Config.VPC.VirtualPeerLinkSource = "" }},
		{"down leg with another member missing", "conflict", func(s *device.Switch) {
			s.Config.Interfaces["port-channel11"] = device.Interface{VPC: 11}
			s.State.VPC.Members[0].Up = false
		}},
		{"down leg with missing peer-link source", "conflict", func(s *device.Switch) {
			s.Config.VPC.VirtualPeerLinkSource = ""
			s.State.VPC.Members[0].Up = false
		}},
		{"only partial FDB on second leg", "incomplete", func(s *device.Switch) {
			s.Coverage = s.Coverage.With(device.DimMACs, evidence.StatusPartial)
		}},
		{"partial FDB supplies HMM port", "incomplete", func(s *device.Switch) {
			s.Coverage = s.Coverage.With(device.DimMACs, evidence.StatusPartial).With(device.DimMACIPs, evidence.StatusComplete)
			s.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: mac, IP: "192.0.2.10", Producer: "HMM"}}
		}},
		{"another MAC on same bundle confirmed", "incomplete", func(s *device.Switch) {
			s.Coverage = s.Coverage.With(device.DimMACs, evidence.StatusPartial).With(device.DimL2Routes, evidence.StatusComplete)
			s.State.L2Routes = []device.L2Route{{Topology: "100", MAC: "0200.0000.0002", Producer: "Local", NextHops: []string{"Po10"}}}
		}},
		{"partial route corroborated by FDB", "dual_homed", func(s *device.Switch) {
			s.Coverage = s.Coverage.With(device.DimL2Routes, evidence.StatusPartial)
			s.State.L2Routes = []device.L2Route{{Topology: "100", MAC: mac, Producer: "Local", NextHops: []string{"Eth1/1"}}}
		}},
		{"partial vpc", "incomplete", func(s *device.Switch) { s.Coverage = s.Coverage.With(device.DimVPC, evidence.StatusPartial) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b := leaf("a"), leaf("b")
			b.Config.VPC.VirtualPeerLink, b.Config.VPC.VirtualPeerLinkSource = "192.0.2.2", "192.0.2.1"
			tc.change(b)
			r := endpoint.Region{Name: "campus", Switches: []*device.Switch{a, b}, Peers: map[string]string{"a": "b", "b": "a"}, ExpectedDomains: map[string]int{"a": 7, "b": 7}}
			index := endpoint.Build([]endpoint.Region{r})
			got := index.Lookup(mac)
			detail := index.LookupGrouped(mac, endpoint.Scope{Region: "campus"})
			if len(detail.Groups) != 1 || detail.Groups[0].Status != tc.want {
				t.Fatalf("expected %s in bridge view, got %+v", tc.want, detail)
			}
			if got.Status != tc.want {
				t.Fatalf("expected %s, got %+v", tc.want, got)
			}
		})
	}
	t.Run("IP needs its own complete binding", func(t *testing.T) {
		t.Parallel()
		const ip = "192.0.2.10"
		a, b := leaf("a"), leaf("b")
		b.Config.VPC.VirtualPeerLink, b.Config.VPC.VirtualPeerLinkSource = "192.0.2.2", "192.0.2.1"
		b.Coverage = b.Coverage.With(device.DimMACIPs, evidence.StatusPartial)
		b.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: mac, IP: ip, Producer: "HMM"}}
		r := endpoint.Region{Name: "campus", Switches: []*device.Switch{a, b}, Peers: map[string]string{"a": "b", "b": "a"}}
		x := endpoint.Build([]endpoint.Region{r})
		if got := x.Lookup(ip); got.Status != "incomplete" {
			t.Errorf("partial IP binding reported as %s", got.Status)
		}
		if got := x.Lookup(mac); got.Status != "dual_homed" {
			t.Errorf("corroborated MAC reported as %s", got.Status)
		}
		b.Coverage = b.Coverage.With(device.DimMACIPs, evidence.StatusComplete)
		if got := endpoint.Build([]endpoint.Region{r}).Lookup(ip); got.Status != "dual_homed" {
			t.Errorf("complete IP binding reported as %s", got.Status)
		}
	})
	t.Run("one address domain cannot join two bridges", func(t *testing.T) {
		t.Parallel()
		a, b := leaf("a"), leaf("b")
		b.Config.VPC.VirtualPeerLink, b.Config.VPC.VirtualPeerLinkSource = "192.0.2.2", "192.0.2.1"
		b.Config.VLANs[100] = device.VLAN{VNI: 20100}
		const ip = "192.0.2.10"
		for _, sw := range []*device.Switch{a, b} {
			sw.Coverage = sw.Coverage.With(device.DimMACIPs, evidence.StatusComplete)
			sw.Config.Interfaces["Vlan100"] = device.Interface{VRF: "red"}
			sw.State.MACIPs = []device.MACIPRoute{{Topology: "100", IP: ip, MAC: mac, Producer: "Local", NextHops: []string{"Po10"}}}
		}
		r := endpoint.Region{Name: "campus", Switches: []*device.Switch{a, b}, Peers: map[string]string{"a": "b", "b": "a"}, ExpectedDomains: map[string]int{"a": 7, "b": 7}}
		x := endpoint.Build([]endpoint.Region{r})
		for _, query := range []string{mac, ip} {
			if got := x.Lookup(query); got.Status != "ambiguous" {
				t.Errorf("bridge mismatch reported as %s", got.Status)
			}
		}
	})
}

func TestScopedDuplicateIPKeepsDomainAndFilters(t *testing.T) {
	t.Parallel()
	const ip = "192.0.2.10"
	sw := &device.Switch{Name: "leaf", Config: device.NewConfig()}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACIPs, evidence.StatusComplete)
	sw.Config.Interfaces["Vlan10"] = device.Interface{VRF: "red"}
	sw.Config.Interfaces["Vlan20"] = device.Interface{VRF: "blue"}
	sw.Config.Interfaces["Vlan30"] = device.Interface{VRF: "red"}
	sw.State.MACIPs = []device.MACIPRoute{
		{Topology: "10", IP: ip, MAC: "0200.0000.0001", Producer: "HMM"},
		{Topology: "10", IP: ip, MAC: "0200.0000.0002", Producer: "BGP", NextHops: []string{"192.0.2.20", "192.0.2.21"}},
		{Topology: "20", IP: ip, MAC: "0200.0000.0003", Producer: "HMM"},
		{Topology: "20", IP: ip, MAC: "0200.0000.0004", Producer: "HMM"},
		{Topology: "30", IP: ip, MAC: "0200.0000.0005", Producer: "HMM"},
	}
	x := endpoint.Build([]endpoint.Region{{Name: "r", Switches: []*device.Switch{sw}}})
	for _, tc := range []struct {
		scope        endpoint.Scope
		macs, issues int
	}{
		{endpoint.Scope{VRF: "red"}, 3, 1}, {endpoint.Scope{VRF: "blue"}, 2, 1},
		{endpoint.Scope{VRF: "red", VLAN: 10}, 2, 1}, {endpoint.Scope{VLAN: 30}, 1, 0},
		{endpoint.Scope{}, 5, 2},
	} {
		got := x.LookupScoped(ip, tc.scope)
		if len(got.MACs) != tc.macs || len(got.Anomalies) != tc.issues {
			t.Errorf("scope %+v got MACs=%v issues=%v", tc.scope, got.MACs, got.Anomalies)
		}
		if tc.issues == 1 {
			for _, m := range sw.State.MACIPs {
				if strings.Contains(strings.Join(got.Anomalies, " "), string(m.MAC)) != slices.Contains(got.MACs, m.MAC) {
					t.Errorf("scope %+v MACs %v and issues %v disagree", tc.scope, got.MACs, got.Anomalies)
				}
			}
		}
	}
}

func TestIPConflictsRespectBridgeAndRegion(t *testing.T) {
	t.Parallel()
	leaf := func(region string, vlan fabric.VLAN, mac fabric.MAC) *device.Switch {
		sw := &device.Switch{Region: region, Config: device.NewConfig()}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
		sw.Config.VLANs[vlan] = device.VLAN{VNI: 10100}
		sw.State.MACIPs = []device.MACIPRoute{{Topology: vlan.String(), IP: "192.0.2.11", MAC: mac, Producer: "HMM"}}
		return sw
	}
	sws := []*device.Switch{leaf("a", 100, "0200.0000.0001"), leaf("a", 200, "0200.0000.0002"), leaf("b", 100, "0200.0000.0003")}
	conflicts := endpoint.IPConflicts(sws)
	if len(conflicts) != 1 || conflicts[0].Kind != "vni" || conflicts[0].Domain != "10100" || conflicts[0].Region != "a" || len(conflicts[0].MACs) != 2 {
		t.Fatalf("bad bridge claims %+v", conflicts)
	}
	for _, sw := range sws {
		clear(sw.Config.VLANs)
	}
	if got := endpoint.IPConflicts(sws); len(got) != 0 {
		t.Fatalf("crossed VLANs or regions: %+v", got)
	}
}

func TestInvalidRemoteDoesNotBecomeVTEP(t *testing.T) {
	t.Parallel()
	const ip = "192.0.2.10"
	sw := &device.Switch{Name: "leaf"}
	domains := map[*device.Switch]map[fabric.VLAN]device.BridgeDomain{sw: {10: {VRF: "blue", VNI: 10100}}}
	for _, hop := range []string{"bad-hop", "224.0.0.2", "::", "fe80::1%foo"} {
		sw.State.MACIPs = []device.MACIPRoute{{Topology: "10", IP: ip, MAC: "0200.0000.0001", Producer: "BGP", NextHops: []string{hop}}}
		res := endpoint.Build([]endpoint.Region{{Name: "r", Switches: []*device.Switch{sw}, Domains: domains}}).Lookup(ip)
		if len(res.Remote) != 1 || res.Remote[0].VTEP != "" || res.Status != "conflict" {
			t.Errorf("hop %q became a verified attachment %+v", hop, res)
		}
	}
}

func TestRoutingDomainPrecedesPortConflicts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, vrf, want, hop string }{
		{"two domains same leaf", "blue", "ambiguous", "Eth1/2"},
		{"one routing domain two bridges", "red", "conflict", "Eth1/1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const ip = "192.0.2.10"
			sw := &device.Switch{Name: "leaf", Region: "r", Config: device.NewConfig()}
			sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACIPs, evidence.StatusComplete)
			sw.Config.Interfaces["Vlan10"] = device.Interface{VRF: "red"}
			sw.Config.Interfaces["Vlan20"] = device.Interface{VRF: tc.vrf}
			sw.Config.VLANs[10] = device.VLAN{VNI: 10100}
			sw.Config.VLANs[20] = device.VLAN{VNI: 10200}
			sw.State.MACIPs = []device.MACIPRoute{
				{Topology: "10", IP: ip, MAC: "0200.0000.0001", Producer: "Local", NextHops: []string{"Eth1/1"}},
				{Topology: "20", IP: ip, MAC: "0200.0000.0002", Producer: "Local", NextHops: []string{tc.hop}},
			}
			got := endpoint.Build([]endpoint.Region{{Name: "r", Switches: []*device.Switch{sw}}}).Lookup(ip)
			if got.Status != tc.want {
				t.Errorf("got %s with anomalies %v; want %s", got.Status, got.Anomalies, tc.want)
			}
		})
	}
}

func TestDuplicateMACAlertSurvivesLocalDeduplication(t *testing.T) {
	t.Parallel()
	const mac, ip = "0200.0000.0001", "192.0.2.10"
	for _, flags := range []string{"Dup", "PF"} {
		t.Run(flags, func(t *testing.T) {
			t.Parallel()
			sw := &device.Switch{Name: "leaf", Config: device.NewConfig()}
			sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).
				With(device.DimMACIPs, evidence.StatusComplete).With(device.DimL2Routes, evidence.StatusComplete)
			sw.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: mac, IP: ip, Producer: "Local", NextHops: []string{"Po10"}}}
			sw.State.L2Routes = []device.L2Route{{Topology: "100", MAC: mac, Flags: flags, Producer: "Local", NextHops: []string{"Po10"}}}
			x := endpoint.Build([]endpoint.Region{{Name: "campus", Switches: []*device.Switch{sw}}})
			for _, query := range []string{mac, ip} {
				got := x.Lookup(query)
				if got.Status != "conflict" || len(got.Anomalies) != 1 || !strings.Contains(got.Anomalies[0], flags) {
					t.Errorf("%s lost %s, status=%q anomalies=%v", query, flags, got.Status, got.Anomalies)
				}
			}
		})
	}
}

func TestUnrelatedAddressCannotHideForwardingEvidence(t *testing.T) {
	t.Parallel()
	const mac, ip, other = "0200.0000.0001", "192.0.2.10", "192.0.2.11"
	for _, source := range []evidence.Dimension{device.DimMACs, device.DimL2Routes} {
		t.Run(string(source), func(t *testing.T) {
			t.Parallel()
			r := endpoint.Region{Name: "campus"}
			for i, addr := range []string{ip, other} {
				sw := &device.Switch{Name: []string{"a", "b"}[i], Config: device.NewConfig()}
				sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).
					With(device.DimMACIPs, evidence.StatusComplete).With(source, evidence.StatusComplete)
				sw.Config.VLANs[100] = device.VLAN{VNI: 10100}
				sw.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: mac, IP: addr, Producer: "Local", NextHops: []string{"Eth1/1"}}}
				if source == device.DimMACs {
					sw.State.MACs = []device.MACEntry{{VLAN: 100, MAC: mac, Port: "Eth1/1"}}
				} else {
					sw.State.L2Routes = []device.L2Route{{Topology: "100", MAC: mac, Producer: "Local", NextHops: []string{"Eth1/1"}}}
				}
				r.Switches = append(r.Switches, sw)
			}
			x := endpoint.Build([]endpoint.Region{r})
			for _, query := range []string{mac, ip, other} {
				got := x.Lookup(query)
				if got.Status != "conflict" || len(got.Attached) != 2 {
					t.Fatalf("%s status=%s attached=%d", query, got.Status, len(got.Attached))
				}
				if query == mac {
					continue
				}
				for _, l := range got.Attached {
					if l.IP != query && (l.IP != "" || l.Source != source) {
						t.Errorf("query %s included unrelated binding %+v", query, l)
					}
				}
			}
		})
	}
}

func TestRemoteL2RouteIsIndependentFromAddressBinding(t *testing.T) {
	t.Parallel()
	const mac, ip = "0200.0000.0001", "192.0.2.10"
	sw := &device.Switch{Name: "leaf", Config: device.NewConfig()}
	for _, d := range []evidence.Dimension{device.DimMACs, device.DimMACIPs, device.DimL2Routes} {
		sw.Coverage = sw.Coverage.With(d, evidence.StatusComplete)
	}
	sw.State.MACIPs = []device.MACIPRoute{{Topology: "100", MAC: mac, IP: ip, Producer: "BGP", NextHops: []string{"192.0.2.2"}}}
	sw.State.L2Routes = []device.L2Route{{Topology: "100", MAC: mac, Producer: "BGP", NextHops: []string{"192.0.2.2"}}}
	sw.State.MACs = []device.MACEntry{{VLAN: 100, MAC: mac, RemoteVTEP: "192.0.2.2"}}
	x := endpoint.Build([]endpoint.Region{{Name: "campus", Switches: []*device.Switch{sw}}})
	for _, query := range []string{mac, ip} {
		got := x.Lookup(query)
		if len(got.Remote) != 2 || got.Remote[0].Source != device.DimL2Routes || got.Remote[1].Source != device.DimMACIPs {
			t.Errorf("%s unexpected remote evidence %+v", query, got.Remote)
		}
	}
}
