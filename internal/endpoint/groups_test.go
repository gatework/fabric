package endpoint_test

import (
	"slices"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/netops/v2/evidence"
)

const (
	ticketIP  = "192.0.2.10"
	ticketMAC = "0200.0000.0001"
)

func ticketLeaf(name, vrf string, vlan fabric.VLAN, vni fabric.VNI) *device.Switch {
	sw := &device.Switch{Name: name, Config: device.NewConfig()}
	for _, dim := range []evidence.Dimension{device.DimConfig, device.DimMACIPs, device.DimL2Routes, device.DimMACs} {
		sw.Coverage = sw.Coverage.With(dim, evidence.StatusComplete)
	}
	sw.Config.VLANs[vlan] = device.VLAN{VNI: vni}
	if vrf != "" {
		sw.Config.Interfaces[vlan.SVI()] = device.Interface{VRF: vrf}
	}
	sw.State.MACIPs = []device.MACIPRoute{{Topology: vlan.String(), MAC: ticketMAC, IP: ticketIP, Producer: "HMM", NextHops: []string{"Ethernet1/1"}}}
	return sw
}

func TestLookupTickets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, query, status string
		scope               endpoint.Scope
		setup               func(*device.Switch)
	}{
		{"LocalIP", ticketIP, "local", endpoint.Scope{}, nil},
		{"MappedIPv4", "::ffff:192.0.2.10", "local", endpoint.Scope{}, nil},
		{"CanonicalMAC", "02:00:00:00:00:01", "local", endpoint.Scope{}, nil},
		{"EmptyCompleteTable", "192.0.2.200", "not_found", endpoint.Scope{}, nil},
		{"UnobservedArea", ticketIP, "incomplete", endpoint.Scope{Region: "elsewhere"}, nil},
		{"UnverifiedIP", ticketIP, "incomplete", endpoint.Scope{}, func(sw *device.Switch) {
			sw.Coverage = sw.Coverage.With(device.DimMACIPs, evidence.StatusPartial)
		}},
		{"UnknownAccessPort", ticketIP, "incomplete", endpoint.Scope{}, func(sw *device.Switch) {
			sw.State.MACIPs[0].NextHops = []string{"Local"}
		}},
		{"ScopedUnresolvedVRF", ticketIP, "incomplete", endpoint.Scope{VRF: "red"}, func(sw *device.Switch) {
			delete(sw.Config.Interfaces, "Vlan100")
		}},
		{"ScopedUnresolvedVNI", ticketIP, "incomplete", endpoint.Scope{VNI: 10100}, func(sw *device.Switch) {
			delete(sw.Config.VLANs, 100)
		}},
		{"KnownOtherTenant", ticketIP, "not_found", endpoint.Scope{VRF: "blue"}, nil},
		{"FrozenRoute", ticketIP, "conflict", endpoint.Scope{}, func(sw *device.Switch) {
			sw.State.MACIPs[0].Flags = "L,Dup,PF,"
		}},
		{"RemoteOnly", ticketIP, "remote_only", endpoint.Scope{}, func(sw *device.Switch) {
			sw.State.MACIPs[0].Producer = "BGP"
			sw.State.MACIPs[0].NextHops = []string{"198.51.100.1"}
		}},
		{"PeerLinkOnly", ticketIP, "remote_only", endpoint.Scope{}, func(sw *device.Switch) {
			sw.State.MACIPs[0].NextHops = []string{"Local"}
			sw.State.MACs = []device.MACEntry{{MAC: ticketMAC, VLAN: 100, PeerLearned: true, Port: "Po100"}}
		}},
		{"CorroboratedLocal", ticketIP, "local", endpoint.Scope{}, func(sw *device.Switch) {
			sw.State.MACIPs[0].NextHops = []string{"Local"}
			sw.State.MACs = []device.MACEntry{{MAC: ticketMAC, VLAN: 100, Port: "Eth1/2"}}
		}},
		{"IncompleteFDB", ticketMAC, "incomplete", endpoint.Scope{}, func(sw *device.Switch) {
			sw.State.MACIPs = nil
			sw.Coverage = sw.Coverage.With(device.DimMACs, evidence.StatusPartial)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sw := ticketLeaf("leaf", "red", 100, 10100)
			if tc.setup != nil {
				tc.setup(sw)
			}
			x := endpoint.Build([]endpoint.Region{{Name: "dc1", Switches: []*device.Switch{sw}}})
			legacy := x.LookupScoped(tc.query, tc.scope)
			detail := x.LookupGrouped(tc.query, tc.scope)
			if detail.Status != tc.status || legacy.Status != detail.Status {
				t.Fatalf("want %s, status=%s legacy=%s, %+v", tc.status, detail.Status, legacy.Status, detail)
			}
			if len(detail.Groups) > 0 && (len(detail.Groups) != 1 || detail.Groups[0].Status != tc.status) {
				t.Fatalf("inconsistent candidate %+v", detail)
			}
			if tc.name == "PeerLinkOnly" && !detail.Groups[0].Remote[0].PeerLearned {
				t.Fatalf("lost peer-link provenance %+v", detail)
			}
			if tc.name == "CorroboratedLocal" && detail.Groups[0].Attached[0].PortSource != device.DimMACs {
				t.Fatalf("lost port source %+v", detail)
			}
		})
	}
}

func TestLookupRetainsLocalConflictAlongsideAmbiguity(t *testing.T) {
	t.Parallel()
	a, b := ticketLeaf("leaf", "blue", 100, 10100), ticketLeaf("second", "blue", 200, 10200)
	b.State.MACIPs[0].MAC = "0200.0000.0002"
	c := ticketLeaf("leaf", "blue", 100, 10100)
	d := ticketLeaf("leaf", "blue", 100, 10100)
	d.State.MACIPs = nil
	d.Coverage = d.Coverage.With(device.DimMACIPs, evidence.StatusNotRequested)
	idx := endpoint.Build([]endpoint.Region{
		{Name: "dc3", Switches: []*device.Switch{d}},
		{Name: "dc2", Switches: []*device.Switch{c}},
		{Name: "dc1", Switches: []*device.Switch{a, b}},
	})
	for range 3 {
		got := idx.LookupGrouped(ticketIP, endpoint.Scope{})
		if got.Status != "ambiguous" || len(got.Groups) != 3 || len(got.Coverage) != 3 {
			t.Fatal(got)
		}
		for i, g := range got.Groups {
			if i == 2 {
				if g.Region != "dc2" || len(g.Anomalies) != 0 || g.Status != "local" {
					t.Fatalf("isolated candidate %+v", g)
				}
				continue
			}
			if g.Region != "dc1" || g.VNI != fabric.VNI(10100+i*100) || g.Status != "conflict" || len(g.Anomalies) != 1 {
				t.Fatalf("lost duplicate IP across two VNIs in one VRF %+v", g)
			}
		}
		if r := got.Coverage[2]; r.Region != "dc3" || r.Complete != 0 || r.Total != 1 || !slices.Equal(r.Missing, []string{"leaf"}) {
			t.Fatal(r)
		}
		got.Groups[0].Attached[0].MAC = ""
	}
	got := idx.LookupGrouped(ticketIP, endpoint.Scope{Region: "dc2"})
	if len(got.Groups) != 1 || len(got.Coverage) != 1 || got.Status != "local" || got.Coverage[0].Complete != 1 {
		t.Fatal(got)
	}
}

func TestLookupVLANTranslationStaysOnOneBridge(t *testing.T) {
	t.Parallel()
	a, b := ticketLeaf("local", "red", 100, 10100), ticketLeaf("remote", "red", 200, 10100)
	b.State.MACIPs[0].Producer = "BGP"
	b.State.MACIPs[0].NextHops = []string{"192.0.2.251"}
	got := endpoint.Build([]endpoint.Region{{Name: "east", Switches: []*device.Switch{a, b}}}).LookupGrouped(ticketIP, endpoint.Scope{})
	if len(got.Groups) != 1 || got.Groups[0].VLAN != 0 || got.Groups[0].VNI != 10100 || len(got.Groups[0].Attached) != 1 || len(got.Groups[0].Remote) != 1 {
		t.Fatal(got)
	}
}
