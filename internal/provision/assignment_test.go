package provision_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/numbering"
	"github.com/gatework/fabric/internal/provision"
)

const (
	leafA = "DC1-LEF01"
	leafB = "DC1-LEF02"
)

func cabledSwitch(name string, ports ...int) *device.Switch {
	address := map[string]string{leafA: "198.51.100.11", leafB: "198.51.100.12", "BMC-SW": "203.0.113.8"}
	s := &device.Switch{Name: name, Mgmt: netip.MustParseAddr(address[name]), Config: device.NewConfig()}
	s.Config.Hostname = name
	s.State.VPC = &device.VPCStatus{DomainID: 10, VirtualPeerLink: true, PeerOK: true, KeepaliveOK: true, ConsistencyOK: true, PerVLANConsistent: true, Type2Consistent: true}
	for _, dim := range []evidence.Dimension{device.DimConfig, device.DimInterfaces, device.DimMACs, device.DimPortChannels, device.DimVPC, device.DimCDP} {
		s.Coverage = s.Coverage.With(dim, evidence.StatusComplete)
	}
	for _, n := range ports {
		p := fmt.Sprintf("Ethernet1/%d", n)
		s.Config.Interfaces[p] = device.Interface{Name: p, Kind: device.KindEthernet}
		s.State.Interfaces = append(s.State.Interfaces, device.InterfaceStatus{Name: p, Status: "down", Reason: "Link not connected"})
	}
	s.Config.VLANs[100], s.Config.VLANs[200] = device.VLAN{VNI: 10100}, device.VLAN{VNI: 10200}
	if name == "BMC-SW" {
		s.Config.VLANs[100] = device.VLAN{}
	}
	return s
}

func TestSheetReservesCablesAndBundleNumbers(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	a, b := cabledSwitch(leafA, 2, 8, 10), cabledSwitch(leafB, 2, 8)
	a.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.12", VirtualPeerLink: "10.0.0.12", VirtualPeerLinkSource: "10.0.0.11"}
	b.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.11", VirtualPeerLink: "10.0.0.11", VirtualPeerLinkSource: "10.0.0.12"}
	// A dangling member and a different Po using vPC 2 both claim numbers.
	a.Config.Interfaces["Ethernet1/45"] = device.Interface{Kind: device.KindEthernet, ChannelGroup: 1}
	b.Config.Interfaces["port-channel55"] = device.Interface{Kind: device.KindPortChannel, VPC: 2}
	b.State.VPC.Members = []device.VPCMember{{ID: 2, Port: "Po55", Up: true, Consistent: true, VLANs: "100"}}
	obs := provision.NewObservation([]*device.Switch{a, b})
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{
		{ID: "uplinks", Server: "server-12", Plane: "业务=100;管理=200", VLANs: "100,200", Mode: "trunk",
			Members: []provision.AccessMember{{Switch: leafA, Port: "auto", NIC: "eth0"}, {Switch: leafB, Port: "auto", NIC: "eth1"}}},
		{ID: "local", Server: "server-12", VLANs: "100", Kind: "port-channel", PortChannel: 3,
			Members: []provision.AccessMember{{Switch: leafA, Port: "eth1/2", NIC: "eth2"}}},
	}}
	out, res := apply(t, in, sheet, obs)
	got := res.Wiring[0]
	if got.Kind != "vpc" || got.PortChannel != 4 || got.Members[0].Port != "Ethernet1/8" || got.Members[1].Port != "Ethernet1/2" {
		t.Fatalf("allocation %+v", got)
	}
	if sheet.Links[0].Members[0].Port != "auto" {
		t.Fatal("mutated input sheet")
	}
	if _, _, err := provision.Apply(out, sheet, obs); !errors.Is(err, provision.ErrInUse) {
		t.Fatalf("duplicate saved server allocated twice: %v", err)
	}
	before := len(in.Regions[0].Attachments)
	b.Config.VLANs[200] = device.VLAN{Suspended: true}
	if _, err := sheet.Apply(in, obs); !errors.Is(err, provision.ErrNotFound) || len(in.Regions[0].Attachments) != before {
		t.Fatalf("partial write after VLAN unavailable: %v", err)
	}
}

func TestSheetAllTrunkAndMappedVLANs(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	a := cabledSwitch(leafA, 8)
	obs := provision.NewObservation([]*device.Switch{a})
	link := provision.AccessLink{Mode: "trunk", AllVLANs: true, ConfirmAll: true, Plane: "业务=100;管理=200", Members: []provision.AccessMember{{Switch: leafA, Port: "Eth1/8"}}}
	out, _ := apply(t, in, provision.AssignmentSheet{Links: []provision.AccessLink{link}}, obs)
	attachments := out.Regions[0].Attachments
	if got := attachments[len(attachments)-1]; !got.Access.AllVLANs || !slices.Equal(got.Networks, []fabric.VLAN{100, 200}) {
		t.Fatalf("lost all-trunk dependencies: %+v", got)
	}
	for _, bad := range []string{"业务=100;管理=100", "业务;管理", "业务=4096", "业务=100;业务=200"} {
		link.Plane = bad
		_, _, err := provision.Apply(in, provision.AssignmentSheet{Links: []provision.AccessLink{link}}, obs)
		if !errors.Is(err, fabric.ErrInvalid) {
			t.Errorf("plane %q: %v", bad, err)
		}
	}
	link.Plane = "业务=100;管理=200"
	link.ConfirmAll = false
	if _, _, err := provision.Apply(in, provision.AssignmentSheet{Links: []provision.AccessLink{link}}, obs); !errors.Is(err, fabric.ErrInvalid) {
		t.Fatalf("unconfirmed open trunk: %v", err)
	}
}

func TestPhysicalAccessEvidence(t *testing.T) {
	t.Parallel()
	const p = "Ethernet1/8"
	a := cabledSwitch(leafA, 8)
	check := func(mac, peer string, want bool) {
		t.Helper()
		if err := provision.CheckAccessPort(a, p, mac, peer); (err == nil) != want {
			t.Fatalf("mac=%q peer=%q want=%t: %v", mac, peer, want, err)
		}
	}
	check("", "", true)
	a.Config.Interfaces[p+".100"] = device.Interface{Kind: device.KindEthernet}
	check("", "", false)
	delete(a.Config.Interfaces, p+".100")
	i := a.Config.Interfaces[p]
	i.Unsupported = []string{"speed"}
	a.Config.Interfaces[p] = i
	check("", "", false)
	i.Unsupported = nil
	a.Config.Interfaces[p] = i
	st := &a.State.Interfaces[0]
	st.Reason = "Administratively down"
	check("", "", false)
	st.Reason = "err-disabled"
	check("", "", false)
	st.Status, st.Up = "up", true
	check("", "", false)
	a.State.MACs = []device.MACEntry{{Port: p, MAC: "1234.0000.abcd", Type: "dynamic"}}
	check("12:34:00:00:AB:CD", "", true)
	check("12:34:00:00:AB:01", "", false)
	check("12:34:00:00:AB:CD", "bmc", false)
	a.Coverage = a.Coverage.With(device.DimCDP, evidence.StatusComplete)
	a.State.Neighbors = []device.CDPNeighbor{{LocalPort: p, SystemName: "bmc"}}
	check("12:34:00:00:AB:CD", "bmc", true)
	a.State.MACs[0].PeerLearned = true
	check("12:34:00:00:AB:CD", "", false)
	a.State.MACs[0].PeerLearned = false
	a.State.MACs[0].Type = "static"
	check("12:34:00:00:AB:CD", "", false)
	check("12:34:00:00:AB:CD", "bmc", false)
	check("12:34:00:00:AB:CD", "another-server", false)
	a.Coverage = a.Coverage.With(device.DimMACs, evidence.StatusPartial)
	check("", "bmc", false)
}

func TestSheetPreservesPrewiredIdentity(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	const port = "Ethernet1/8"
	a := cabledSwitch(leafA, 8)
	a.State.Interfaces[0] = device.InterfaceStatus{Name: port, Status: "up", Up: true}
	a.State.MACs = []device.MACEntry{{Port: port, MAC: "1234.0000.abcd", Type: "dynamic"}}
	a.State.Neighbors = []device.CDPNeighbor{{LocalPort: port, DeviceID: "server42"}}
	a.Coverage = a.Coverage.With(device.DimCDP, evidence.StatusComplete)
	m := provision.AccessMember{Switch: leafA, Port: "Eth1/8", ExpectedMAC: "1234.0000.abcd", ExpectedNeighbor: "server42"}
	q := provision.AssignmentSheet{Links: []provision.AccessLink{{VLANs: "100", Members: []provision.AccessMember{m}}}}
	out, _ := apply(t, in, q, provision.NewObservation([]*device.Switch{a}))
	body, err := fabric.EncodeIntent(out)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := fabric.DecodeIntent(body)
	if err != nil {
		t.Fatal(err)
	}
	links := stored.Regions[0].Attachments
	p := links[len(links)-1].Access
	if p.ExpectedMACs[leafA][port] != m.ExpectedMAC || p.ExpectedNeighbors[leafA][port] != m.ExpectedNeighbor {
		t.Fatalf("lost endpoint requirements: %+v", p)
	}
}

func TestSheetBindsObservationToInventory(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	target := cabledSwitch(leafA, 8)
	unrelated := cabledSwitch(leafA, 1)
	unrelated.Mgmt = netip.MustParseAddr("203.0.113.99")
	q := provision.AssignmentSheet{Links: []provision.AccessLink{{VLANs: "100", Members: []provision.AccessMember{{Switch: leafA, Port: "auto"}}}}}
	_, got := apply(t, in, q, provision.NewObservation([]*device.Switch{target, unrelated}))
	if got.Wiring[0].Members[0].Port != "Ethernet1/8" {
		t.Fatalf("used another device's observation: %+v", got)
	}
	for _, obs := range [][]*device.Switch{{unrelated}, {target, target}} {
		if _, _, err := provision.Apply(in, q, provision.NewObservation(obs)); !errors.Is(err, provision.ErrNotFound) {
			t.Fatalf("invalid identity accepted: %v", err)
		}
	}
}

func TestQuickVPCCrossChecksPeerIdentity(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	a, b := cabledSwitch(leafA, 8), cabledSwitch(leafB, 8)
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{{VLANs: "100", Members: []provision.AccessMember{{Switch: leafA, Port: "auto"}, {Switch: leafB, Port: "auto"}}}}}
	obs := provision.NewObservation([]*device.Switch{a, b})
	if _, _, err := provision.Apply(in, sheet, obs); err == nil || !strings.Contains(err.Error(), "domain") {
		t.Fatalf("missing vPC configuration: %v", err)
	}
	a.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.22", VirtualPeerLink: "10.0.0.12", VirtualPeerLinkSource: "10.0.0.11"}
	b.Config.VPC = &device.VPCDomain{ID: 10, KeepaliveDest: "198.51.100.11", VirtualPeerLink: "10.0.0.11", VirtualPeerLinkSource: "10.0.0.12"}
	if _, _, err := provision.Apply(in, sheet, obs); err == nil || !strings.Contains(err.Error(), "keepalive") {
		t.Fatalf("wrong peer address: %v", err)
	}
	a.Config.VPC.KeepaliveDest = b.Mgmt.String()
	a.Config.VPC.VirtualPeerLinkSource = ""
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrNotFound) {
		t.Fatalf("virtual peer without a source admitted: %v", err)
	}
	a.Config.VPC.VirtualPeerLinkSource = "10.0.0.11"
	a.State.VPC.PeerOK = false
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrNotFound) {
		t.Fatalf("unestablished peer accepted: %v", err)
	}
	a.State.VPC.PeerOK = true
	a.State.VPC.Members = []device.VPCMember{{Port: "Po15", ID: 15, Consistent: true, ViaPeer: true}}
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrNotFound) {
		t.Fatalf("peer-forwarded local leg admitted a new attachment: %v", err)
	}
	a.State.VPC.Members = nil
	for _, flag := range []*bool{&b.State.VPC.ConsistencyOK, &b.State.VPC.PerVLANConsistent, &b.State.VPC.Type2Consistent} {
		*flag = false
		if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrNotFound) {
			t.Fatalf("inconsistent peer accepted: %v", err)
		}
		*flag = true
	}
	r, _, _ := in.Locate(leafA)
	pair, _ := r.Pair(leafA)
	pair.PeerLink, pair.PortChannel = fabric.PeerLinkPhysical, 99
	for i, peer := range []*device.Switch{a, b} {
		pair.Members[i].PeerLinkPorts = []string{"Eth1/48"}
		peer.Config.VPC.VirtualPeerLink, peer.Config.VPC.VirtualPeerLinkSource = "", ""
		peer.State.VPC.VirtualPeerLink = false
		peer.State.VPC.PeerLinks = []device.VPCLink{{Port: "Po99", Up: true}}
		peer.Config.Interfaces["port-channel99"] = device.Interface{Kind: device.KindPortChannel, PeerLink: true}
		peer.Config.Interfaces["Ethernet1/48"] = device.Interface{Kind: device.KindEthernet, ChannelGroup: 99}
	}
	if err := provision.VerifyAccessPair(r, obs, leafA); err != nil {
		t.Fatalf("valid physical peers: %v", err)
	}
	for _, links := range [][]device.VPCLink{nil, {{Port: "Po99"}}, {{Port: "Po100", Up: true}}, {{Port: "Po99", Up: true}, {Port: "Po99", Up: true}}} {
		a.State.VPC.PeerLinks = links
		if err := provision.VerifyAccessPair(r, obs, leafA); !errors.Is(err, provision.ErrNotFound) {
			t.Fatalf("unproven physical peer-link %+v: %v", links, err)
		}
	}
	a.State.VPC.PeerLinks = []device.VPCLink{{Port: "Po99", Up: true}}
	delete(a.Config.Interfaces, "Ethernet1/48")
	a.Config.Interfaces["Ethernet1/47"] = device.Interface{Kind: device.KindEthernet, ChannelGroup: 99}
	if err := provision.VerifyAccessPair(r, obs, leafA); !errors.Is(err, provision.ErrConflict) {
		t.Fatalf("wrong physical peer-link member: %v", err)
	}
}

func TestServerOOBWithFabricLinks(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	in.Regions = append(in.Regions, &fabric.Region{Name: "management"})
	const oob = "BMC-SW"
	withOOB, _ := apply(t, in, provision.AddSwitch{Region: "management", Name: oob, Role: fabric.RoleOOB, Mgmt: netip.MustParseAddr("203.0.113.8")}, nil)
	leaf, bmc := cabledSwitch(leafA, 8), cabledSwitch(oob, 3)
	obs := provision.NewObservation([]*device.Switch{leaf, bmc})
	link := func(id, plane, sw, nic string) provision.AccessLink {
		return provision.AccessLink{ID: id, Server: "compute-1", Plane: plane, VLANs: "100", Members: []provision.AccessMember{{Switch: sw, Port: "auto", NIC: nic}}}
	}
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{
		link("storage", "存储", leafA, "eth0"), link("bmc", "带外", oob, "bmc0"),
	}}
	out, res := apply(t, withOOB, sheet, obs)
	if len(res.Affected) != 2 || len(res.Wiring) != 2 || !slices.Contains(res.Affected, oob) {
		t.Fatalf("lost target: %+v", res)
	}
	r, ok := out.Region("management")
	if !ok || r.Fabric.ASN != 0 || len(r.Networks) != 0 || len(r.Attachments) != 1 {
		t.Fatalf("unexpected OOB intent: %+v", r)
	}
	if _, err := fabric.EncodeIntent(out); err != nil {
		t.Fatalf("OOB intent serialization: %v", err)
	}
}

func TestSheetRejectsReservedVLANsAndWrongHostname(t *testing.T) {
	t.Parallel()
	in, _ := setup(t)
	sw := cabledSwitch(leafA, 8)
	sw.Config.VLANs[999] = device.VLAN{VNI: 50000}
	sw.Config.VRFs["observed-only"] = device.VRF{VNI: 60001}
	sw.Config.VLANs[500] = device.VLAN{VNI: 60001}
	sw.Config.VLANs[501] = device.VLAN{}
	sw.Config.Interfaces["Vlan501"] = device.Interface{IPForward: true}
	sw.Config.VLANs[502] = device.VLAN{}
	sw.Config.NVEInfraVLANs = new(numbering.Of[uint16](502))
	obs := provision.NewObservation([]*device.Switch{sw})
	for _, vlan := range []string{"999", "500", "501", "502"} {
		link := provision.AccessLink{VLANs: vlan, Members: []provision.AccessMember{{Switch: leafA, Port: "auto"}}}
		if _, _, err := provision.Apply(in, provision.AssignmentSheet{Links: []provision.AccessLink{link}}, obs); err == nil {
			t.Fatalf("assigned reserved VLAN %s", vlan)
		}
	}
	sw.Config.Hostname = "existing-switch"
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{{VLANs: "100", Members: []provision.AccessMember{{Switch: leafA, Port: "auto"}}}}}
	if _, _, err := provision.Apply(in, sheet, obs); !errors.Is(err, provision.ErrConflict) {
		t.Fatalf("accepted unregistered hostname: %v", err)
	}
	_, inventory, _ := in.Locate(leafA)
	inventory.Aliases = []string{"EXISTING-SWITCH"}
	if _, _, err := provision.Apply(in, sheet, obs); err != nil {
		t.Fatalf("declared hostname alias: %v", err)
	}
}

func TestRuntimeBundleNumberClaims(t *testing.T) {
	t.Parallel()
	sw := cabledSwitch(leafA, 8)
	sw.State.Interfaces = append(sw.State.Interfaces, device.InterfaceStatus{Name: "Po3"})
	sw.State.PortChannels = []device.PortChannel{{Group: 4}}
	sw.State.VPC.Members = []device.VPCMember{{ID: 5, Port: "Po6"}}
	for _, id := range []int{3, 4, 5, 6} {
		if err := provision.CheckAccessBundleNumber(sw, id, true); !errors.Is(err, provision.ErrInUse) {
			t.Fatalf("claim %d: %v", id, err)
		}
	}
	if err := provision.CheckAccessBundleNumber(sw, 7, true); err != nil {
		t.Fatal(err)
	}
	sw.Coverage = sw.Coverage.With(device.DimPortChannels, evidence.StatusPartial)
	if err := provision.CheckAccessBundleNumber(sw, 7, false); !errors.Is(err, provision.ErrNotFound) {
		t.Fatalf("unknown Po summary: %v", err)
	}
}

func TestDiscoveryRequiredForAssignment(t *testing.T) {
	t.Parallel()
	sw := cabledSwitch(leafA, 8)
	const port = "Eth1/8"
	sw.Coverage = sw.Coverage.With(device.DimCDP, evidence.StatusPartial)
	check := func(peer string, ok bool) {
		t.Helper()
		if err := provision.CheckAccessPort(sw, port, "", peer); (err == nil) != ok {
			t.Errorf("expected eligible=%v: %v", ok, err)
		}
	}
	check("", false)
	sw.Coverage = sw.Coverage.With(device.DimLLDP, evidence.StatusComplete)
	check("", true)
	sw.State.LLDP = []device.LLDPNeighbor{{LocalPort: port, SystemName: "host", RemotePort: "Eth1/1"}}
	check("", false)
	sw.State.Interfaces[0].Up = true
	sw.State.Interfaces[0].Status = "up"
	check("host", true)
	sw.Coverage = sw.Coverage.With(device.DimCDP, evidence.StatusComplete)
	sw.State.Neighbors = []device.CDPNeighbor{{LocalPort: "Ethernet1/8", DeviceID: "other", RemotePort: "Eth1/1"}}
	check("other", false)
	check("host", false)
}
