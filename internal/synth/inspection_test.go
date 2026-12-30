package synth_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/status"
	"github.com/gatework/fabric/internal/topology"
	"github.com/gatework/netops/v2/evidence"
)

const checkLeaf = "R00-LEF001"

func TestOSPFReportsAgreeOnWrongNeighbor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reason string
		change       func([]device.OSPFNeighbor) []device.OSPFNeighbor
	}{
		{"wrong_rid", "wrong_peer", func(n []device.OSPFNeighbor) []device.OSPFNeighbor { n[0].RouterID = "192.0.2.1"; return n }},
		{"wrong_ip", "wrong_peer", func(n []device.OSPFNeighbor) []device.OSPFNeighbor { n[0].Address = n[1].Address; return n }},
		{"swapped_interface", "wrong_peer", func(n []device.OSPFNeighbor) []device.OSPFNeighbor {
			n[0].Interface, n[1].Interface = n[1].Interface, n[0].Interface
			return n
		}},
		{"conflicting", "conflicting_rows", func(n []device.OSPFNeighbor) []device.OSPFNeighbor { return append(n, n[0]) }},
		{"missing", "missing_peer", func(n []device.OSPFNeighbor) []device.OSPFNeighbor { return n[1:] }},
		{"process", "wrong_process_or_vrf", func(n []device.OSPFNeighbor) []device.OSPFNeighbor { n[0].Process = "other"; return n }},
		{"vrf", "wrong_process_or_vrf", func(n []device.OSPFNeighbor) []device.OSPFNeighbor { n[0].VRF = "mgmt"; return n }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := small()
			r, all := f.Intent.Regions[0], assemble(f)
			all[2].State.OSPF = tc.change(all[2].State.OSPF)
			rows := assure.InspectPeers(r.Name, r, all)
			if !slices.ContainsFunc(rows, func(row assure.Inspection) bool {
				return row.Switch == checkLeaf && row.Item == "ospf" && row.Reason == tc.reason && row.Status == "fail"
			}) {
				t.Fatalf("missing %s on %s", tc.reason, checkLeaf)
			}
			if !slices.ContainsFunc(rows, func(row assure.Inspection) bool {
				return row.Peer == checkLeaf && row.Item == "ospf" && row.Reason == "one_way"
			}) {
				t.Fatal("healthy reverse row overrode the wrong peer")
			}
			c, ok := linkOf(topology.Run(r, all), leafSpine1)
			if !ok || c.Healthy() {
				t.Fatal("misidentified adjacency healthy in topology")
			}
			got := status.Build([]status.Input{{Name: r.Name, Intent: r, Switches: all}})
			for _, s := range got.Regions[0].Switches {
				if (s.Name == checkLeaf || s.Name == "R00-SPN001") && (s.Level == status.LevelHealthy || s.OSPF.Up == s.OSPF.Total || s.OSPF.Down == 0) {
					t.Fatalf("misidentified adjacency healthy in status: %+v", s)
				}
			}
		})
	}
}

func TestPeerDirectionAndCoverage(t *testing.T) {
	t.Parallel()
	f := small()
	r, all := f.Intent.Regions[0], assemble(f)
	first := assure.InspectPeers(r.Name, r, all)
	for _, row := range first {
		if row.Status == "fail" {
			t.Errorf("unexpected failure %+v", row)
		}
	}
	if !slices.Equal(first, assure.InspectPeers(r.Name, r, all)) {
		t.Fatal("inspection order changed")
	}
	all[0].Coverage = all[0].Coverage.With(device.DimBGP, evidence.StatusPartial).With(device.DimOSPF, evidence.StatusPartial)
	all[2].State.NVEPeers[0].Up = false
	all[2].State.BGP.Neighbors[1].AS = 65201
	rows := assure.InspectPeers(r.Name, r, all)
	for _, tc := range []struct{ item, why, status string }{
		{"ospf", "reverse_unavailable", "unknown"},
		{"bgp", "reverse_unavailable", "unknown"},
		{"bgp", "wrong_asn", "fail"},
		{"nve", "nve_down", "fail"},
	} {
		if !slices.ContainsFunc(rows, func(v assure.Inspection) bool {
			return v.Switch == checkLeaf && v.Item == tc.item && v.Reason == tc.why && v.Status == tc.status
		}) {
			t.Errorf("missing %+v", tc)
		}
	}
	for _, row := range assure.InspectPeers(r.Name, nil, all[2:3]) {
		if row.Reason == "missing_peer" || row.Reason == "one_way" {
			t.Fatalf("invented full mesh %+v", row)
		}
	}
}

func TestGatewayManagedChecksUseDeclaredNetwork(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		item   string
		change func(*device.Config, *device.Interface)
	}{
		{"vrf", func(_ *device.Config, i *device.Interface) { i.VRF = "OTHER" }},
		{"addresses", func(_ *device.Config, i *device.Interface) { i.Addresses[0] = netip.MustParsePrefix("10.0.10.1/25") }},
		{"anycast", func(_ *device.Config, i *device.Interface) { i.Anycast = false }},
		{"anycast_mac", func(c *device.Config, _ *device.Interface) { c.AnycastGatewayMAC = "" }},
		{"mtu", func(_ *device.Config, i *device.Interface) { i.MTU = 1500 }},
		{"l2_vni", func(c *device.Config, _ *device.Interface) { c.VLANs[100] = device.VLAN{VNI: 12345} }},
		{"l3_vni", func(c *device.Config, _ *device.Interface) { c.VRFs["PROD"] = device.VRF{VNI: 12345} }},
		{"l2_member", func(c *device.Config, _ *device.Interface) { delete(c.NVE.Members, 10100) }},
		{"svi", func(c *device.Config, _ *device.Interface) { delete(c.Interfaces, "Vlan100") }},
	} {
		t.Run(tc.item, func(t *testing.T) {
			t.Parallel()
			f := small()
			r, all := f.Intent.Regions[0], assemble(f)
			c := all[2].Config
			i := c.Interfaces["Vlan100"]
			tc.change(c, &i)
			if tc.item != "svi" {
				c.Interfaces["Vlan100"] = i
			}
			rows := assure.InspectGateways(r.Name, r, all)
			if !slices.ContainsFunc(rows, func(row assure.Inspection) bool {
				return row.Item == tc.item && row.VNI == 10100 && row.VRF == "PROD" && row.Switch == checkLeaf && row.Status == "fail"
			}) {
				t.Fatalf("lost %s mismatch after regrouping", tc.item)
			}
		})
	}
}

func TestGatewayObservationAndRuntime(t *testing.T) {
	t.Parallel()
	f := small()
	r, all := f.Intent.Regions[0], assemble(f)
	for _, row := range assure.InspectGateways(r.Name, r, all) {
		if row.Status == "fail" {
			t.Errorf("unexpected failure %+v", row)
		}
	}
	all[2].State.Interfaces = append(all[2].State.Interfaces, device.InterfaceStatus{Name: "Vlan100", Status: "down"})
	all[2].State.NVEVNIs[0].Up = false
	all[3].Coverage = all[3].Coverage.With(device.DimConfig, evidence.StatusPartial)
	r.Networks[0].Placement, r.Networks[0].Switches = fabric.PlaceSelected, []string{all[2].Name, all[3].Name}
	rows := assure.InspectGateways(r.Name, r, all)
	for _, why := range []string{"configuration_unavailable", "extra_gateway", "svi_down", "vni_down"} {
		if !slices.ContainsFunc(rows, func(row assure.Inspection) bool { return row.VNI == 10100 && row.Reason == why }) {
			t.Errorf("missing %s", why)
		}
	}
	i := all[2].Config.Interfaces["Vlan100"]
	i.Secondary = []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}
	all[2].Config.Interfaces["Vlan100"] = i
	rows = assure.InspectGateways(r.Name, nil, all)
	diff := 0
	for _, row := range rows {
		if row.VNI == 10100 && row.Item == "gateway" && row.Status == "observed" && row.Reason == "divergent" {
			diff++
		}
		if row.Reason == "extra_gateway" || row.Reason == "missing_svi" {
			t.Fatalf("guessed placement %+v", row)
		}
	}
	if diff != 5 {
		t.Errorf("expected all 5 observed values, got %d", diff)
	}
}

func TestGatewayRuntimeBindsL3ToDeclaredTenant(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, status, reason string }{
		{"ok", "ok", ""},
		{"missing", "fail", "missing_vni"},
		{"down", "fail", "vni_down"},
		{"duplicate", "fail", "conflicting_rows"},
		{"wrong_layer", "fail", "mismatch"},
		{"wrong_vrf", "fail", "mismatch"},
		{"partial", "unknown", "vni_unavailable"},
		{"no_domain", "unknown", "identity_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := small()
			r, all := f.Intent.Regions[0], assemble(f)
			sw := all[2]
			i := slices.IndexFunc(sw.State.NVEVNIs, func(v device.NVEVNI) bool { return v.VNI == 50000 })
			if i < 0 {
				t.Fatal("missing L3 fixture")
			}
			v := &sw.State.NVEVNIs[i]
			switch tc.name {
			case "missing":
				sw.State.NVEVNIs = slices.Delete(sw.State.NVEVNIs, i, i+1)
			case "down":
				v.Up, v.State = false, "Down"
			case "duplicate":
				sw.State.NVEVNIs = append(sw.State.NVEVNIs, *v)
			case "wrong_layer":
				v.Layer = "L2"
			case "wrong_vrf":
				v.Domain = "STAGING"
			case "no_domain":
				v.Domain = ""
			case "partial":
				sw.Coverage = sw.Coverage.With(device.DimNVEVNIs, evidence.StatusPartial)
			}
			count := 0
			for _, row := range assure.InspectGateways(r.Name, r, all) {
				if row.Switch == checkLeaf && row.Item == "l3_vni_state" && row.VNI == 10100 && row.VRF == "PROD" {
					if row.Status != tc.status || row.Reason != tc.reason || row.Expected != "50000 Up L3 PROD" {
						t.Errorf("wrong L3 verdict %+v", row)
					}
					count++
				}
			}
			if count != 1 {
				t.Fatalf("wanted one L3 check scoped by L2 VNI, got %d", count)
			}
		})
	}
}

func TestOSPFStatusRequiresVerifiedReverseWitness(t *testing.T) {
	t.Parallel()
	f := small()
	r, all := f.Intent.Regions[0], assemble(f)
	all[0].Coverage = all[0].Coverage.With(device.DimOSPF, evidence.StatusPartial)
	got := status.Build([]status.Input{{Name: r.Name, Intent: r, Switches: all}})
	for _, sw := range got.Regions[0].Switches {
		if sw.Name == checkLeaf {
			if sw.OSPF.Up != 1 || sw.OSPF.Total != 2 || sw.OSPF.Known || sw.Level == status.LevelHealthy {
				t.Fatalf("partial reverse accepted: %+v", sw)
			}
			return
		}
	}
	t.Fatal("missing local leaf")
}

func TestGatewayVRFFilterKeepsMissingSVIWithoutGuessing(t *testing.T) {
	t.Parallel()
	f := small()
	all := assemble(f)
	delete(all[2].Config.Interfaces, "Vlan100")
	missing := func() assure.Inspection {
		t.Helper()
		for _, row := range assure.InspectGateways("dc", nil, all) {
			if row.Switch == checkLeaf && row.VNI == 10100 && row.Reason == "gateway_not_observed" {
				if row.VRF != "" {
					t.Fatalf("VRF was invented: %+v", row)
				}
				return row
			}
		}
		t.Fatal("missing SVI row not returned")
		return assure.Inspection{}
	}
	if row := missing(); !row.MatchesVRF("PROD") || row.MatchesVRF("STAGE") || !row.MatchesVRF("") {
		t.Fatalf("unique VRF context was not retained: %+v", row)
	}
	i := all[3].Config.Interfaces["Vlan100"]
	i.VRF = "STAGE"
	all[3].Config.Interfaces["Vlan100"] = i
	if row := missing(); row.MatchesVRF("PROD") || row.MatchesVRF("STAGE") || !row.MatchesVRF("") {
		t.Fatalf("ambiguous VRF was inferred: %+v", row)
	}
}

func TestPeerIntentWithoutManagedUnderlay(t *testing.T) {
	t.Parallel()
	f := small()
	r, all := f.Intent.Regions[0], assemble(f)
	r.Underlay = nil
	r.VPCPairs[0].Domain += 100
	got := assure.InspectPeers(r.Name, r, all)
	if !slices.ContainsFunc(got, func(v assure.Inspection) bool {
		return v.Switch == checkLeaf && v.Item == "vpc" && v.Status == "fail" && v.Reason == "wrong_domain"
	}) {
		t.Fatal("unmanaged underlay hid a declared vPC domain mismatch")
	}
	for _, row := range got {
		if row.Item != "vpc" && row.Status == "ok" {
			t.Fatalf("inferred a managed adjacency: %+v", row)
		}
	}
}

func TestPeerReverseSessionReason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, reason string
	}{
		{"asn", "reverse_wrong_asn"},
		{"down", "one_way"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := small()
			r, all := f.Intent.Regions[0], assemble(f)
			n := &all[2].State.BGP.Neighbors[0]
			if tc.name == "down" {
				n.Established = false
			} else {
				n.AS = 65201
			}
			rows := assure.InspectPeers(r.Name, r, all)
			if !slices.ContainsFunc(rows, func(v assure.Inspection) bool {
				return v.Peer == checkLeaf && v.Item == "bgp" && v.Status == "fail" && v.Reason == tc.reason
			}) {
				t.Fatalf("missing %s in reverse view", tc.reason)
			}
		})
	}
}
