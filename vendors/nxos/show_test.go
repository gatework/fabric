package nxos_test

import (
	"strings"
	"testing"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

func observe(tb testing.TB, dim evidence.Dimension, fixture string) *device.Switch {
	tb.Helper()
	sw := &device.Switch{}
	nxos.Observe(tb.Context(), sw, dim, readFixture(tb, fixture))
	if s := sw.Coverage.Status(dim); s != evidence.StatusComplete {
		tb.Fatalf("%s status %s issues %+v", dim, s, sw.Issues[dim])
	}
	return sw
}

func TestObserveOverlay(t *testing.T) {
	t.Parallel()
	peers := observe(t, device.DimNVEPeers, "nve_peers.txt").State.NVEPeers
	if len(peers) != 2 || !peers[0].Up || peers[1].Up || peers[0].RouterMAC != "5254.0000.0001" {
		t.Errorf("nve peers = %+v", peers)
	}
	vnis := observe(t, device.DimNVEVNIs, "nve_vni.txt").State.NVEVNIs
	if len(vnis) != 3 || vnis[1].Up || vnis[2].Layer != "L3" || vnis[2].Domain != "PROD" || vnis[0].Flags != "SA" {
		t.Errorf("nve vnis = %+v", vnis)
	}
	bgp := observe(t, device.DimBGP, "bgp.txt").State.BGP
	if bgp.LocalAS != 65001 || bgp.CapablePeers != 1 || len(bgp.Neighbors) != 2 {
		t.Fatalf("bgp = %+v", bgp)
	}
	if n := bgp.Neighbors[0]; !n.Established || n.Prefixes != 2212 {
		t.Errorf("established neighbor = %+v", n)
	}
	if n := bgp.Neighbors[1]; n.Established || n.State != "Idle" {
		t.Errorf("idle neighbor = %+v", n)
	}
	ospf := observe(t, device.DimOSPF, "ospf.txt").State.OSPF
	if len(ospf) != 2 || !ospf[0].Full || ospf[1].Full || ospf[0].Interface != "Ethernet1/49" || ospf[0].State != "FULL/ -" {
		t.Errorf("ospf = %+v", ospf)
	}
}

func TestObserveVPCWrappedRows(t *testing.T) {
	t.Parallel()
	v := observe(t, device.DimVPC, "vpc.txt").State.VPC
	if v == nil || v.DomainID != 10 || !v.PeerOK || !v.KeepaliveOK || v.PerVLANConsistent || !v.VirtualPeerLink {
		t.Fatalf("vpc = %+v", v)
	}
	if len(v.PeerLinks) != 1 || v.PeerLinks[0].Port != "port-channel100" {
		t.Errorf("peer links = %+v", v.PeerLinks)
	}
	if len(v.Members) != 2 {
		t.Fatalf("members = %+v", v.Members)
	}
	if m := v.Members[0]; m.VLANs != "100-101,999" || !m.Consistent || !m.Up {
		t.Errorf("wrapped vlans = %+v", m)
	}
	m := v.Members[1]
	if m.Up || m.Consistent || !m.ConsistencyNA || !m.Degraded() || m.Reason != "Consistency Check Not Performed" {
		t.Errorf("wrapped reason = %+v", m)
	}
}

func TestVPCMemberForwardingAndIncompleteEvidence(t *testing.T) {
	t.Parallel()
	raw := readFixture(t, "vpc_ready.txt")
	for _, tc := range []struct {
		label, from, to string
	}{
		{"invalid consistency", "Per-vlan consistency status       : success", "Per-vlan consistency status       : ?"},
		{"missing consistency", "Type-2 consistency status", "Other field"},
		{"unknown mode", "Enabled", "Automatic"},
		{"truncated Not Applicable", "up     success", "down*  Not    "},
		{"invalid member", "up     success", "down*  bad    "},
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimVPC, strings.Replace(raw, tc.from, tc.to, 1))
		if sw.Has(device.DimVPC) {
			t.Fatalf("%s treated as complete", tc.label)
		}
	}
	for _, state := range []string{"success", "failed "} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimVPC, strings.Replace(raw, "up     success", "down*  "+state, 1))
		if !sw.Has(device.DimVPC) || len(sw.State.VPC.Members) != 1 {
			t.Fatalf("member failed to parse: %+v", sw.Issues)
		}
		m := sw.State.VPC.Members[0]
		if !m.ViaPeer || m.Forwarding() || m.Degraded() != (state == "success") {
			t.Fatalf("wrong verdict for %+v", m)
		}
	}
}

func TestObserveTables(t *testing.T) {
	t.Parallel()
	ifs := observe(t, device.DimInterfaces, "interfaces.txt").State.Interfaces
	byName := map[string]device.InterfaceStatus{}
	for _, i := range ifs {
		byName[i.Name] = i
	}
	if e := byName["Ethernet1/3"]; e.Up || e.Reason != "XCVR not inserted" {
		t.Errorf("Ethernet1/3 = %+v", e)
	}
	if e := byName["Ethernet1/1"]; !e.Up || e.PortChannel != 10 {
		t.Errorf("Ethernet1/1 = %+v", e)
	}
	if len(byName) != 8 {
		t.Errorf("interfaces = %d %+v", len(byName), ifs)
	}
	pcs := observe(t, device.DimPortChannels, "port_channels.txt").State.PortChannels
	if len(pcs) != 2 || len(pcs[0].Members) != 3 || pcs[0].Members[1].Bundled || !pcs[0].Up {
		t.Errorf("port-channels = %+v", pcs)
	}
	macs := observe(t, device.DimMACs, "macs.txt").State.MACs
	if len(macs) != 4 || macs[0].RemoteVTEP != "10.0.1.200" || macs[1].Port != "port-channel10" || macs[1].PeerLearned || !macs[2].PeerLearned || macs[3].VLAN != 0 {
		t.Errorf("macs = %+v", macs)
	}
}

func TestPortChannelEmptySummaryRequiresHeader(t *testing.T) {
	t.Parallel()
	header, _, ok := strings.Cut(readFixture(t, "port_channels.txt"), "10    Po10")
	if !ok {
		t.Fatal("missing port-channel fixture data row")
	}
	for _, tc := range []struct {
		text string
		want evidence.Status
	}{
		{"   \n", evidence.StatusPartial}, {"Group unknown", evidence.StatusPartial}, {header, evidence.StatusComplete},
	} {
		sw := &device.Switch{Config: device.NewConfig()}
		nxos.Observe(t.Context(), sw, device.DimPortChannels, tc.text)
		if got := sw.Coverage.Status(device.DimPortChannels); got != tc.want || len(sw.State.PortChannels) != 0 {
			t.Errorf("summary %q: status %s, rows %v", tc.text, got, sw.State.PortChannels)
		}
	}
	sw := &device.Switch{}
	nxos.Observe(t.Context(), sw, device.DimPortChannels, header+"10 Po10(SU) Eth LACP Eth1/1(P) Eth1/2(?)\n")
	if sw.Has(device.DimPortChannels) {
		t.Fatal("accepted unknown member in port-channel summary")
	}
	for _, tc := range []struct {
		tail     string
		complete bool
	}{{" --", true}, {"", false}, {" Eth1/9(X)", false}, {" Eth1/9(P) garbage", false}, {" Eth1/9(P) Ethernet1/9(P)", false}, {"\n  Eth1/9(P)", true}} {
		nxos.Observe(t.Context(), sw, device.DimPortChannels, header+"10 Po10(SU) Eth LACP"+tc.tail+"\n")
		if sw.Has(device.DimPortChannels) != tc.complete {
			t.Errorf("tail %q: %v", tc.tail, sw.Coverage.Status(device.DimPortChannels))
		}
	}
}

func TestMACCaseMatchesAcrossShowTables(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	const want = "aabc.0000.ddef"
	nxos.Observe(t.Context(), sw, device.DimMACs, "VLAN MAC Address Type age Secure NTFY Ports\n* 100 AABC.0000.DdEF dynamic 0 F F Eth1/1")
	nxos.Observe(t.Context(), sw, device.DimL2Routes, "Topology MAC Address Prod Flags Seq No Next-Hops\n100 AaBC.0000.DDEF Local L 0 Ethernet1/1")
	nxos.Observe(t.Context(), sw, device.DimMACIPs, "Topology MAC Address Host IP Prod Flags Seq No Next-Hops\n100 AABC.0000.DDEF 192.0.2.1 HMM L 0 Local")
	if len(sw.State.MACs) != 1 || len(sw.State.L2Routes) != 1 || len(sw.State.MACIPs) != 1 || sw.State.MACs[0].MAC != want || sw.State.L2Routes[0].MAC != want || sw.State.MACIPs[0].MAC != want {
		t.Fatalf("MAC evidence: %+v", sw.State)
	}
}

func TestObserveRoutes(t *testing.T) {
	t.Parallel()
	routes := observe(t, device.DimL2Routes, "l2routes.txt").State.L2Routes
	if len(routes) != 3 || routes[0].NextHops[0] != "10.0.1.200" || len(routes[0].NextHops) != 1 || routes[2].Sequence != 12 {
		t.Errorf("l2routes = %+v", routes)
	}
	for _, f := range []string{"macip_new.txt", "macip_old.txt"} {
		ips := observe(t, device.DimMACIPs, f).State.MACIPs
		if len(ips) == 0 || ips[0].IP != "10.10.100.21" || ips[0].Producer != "BGP" || ips[0].NextHops[0] != "10.0.1.200" {
			t.Errorf("%s = %+v", f, ips)
		}
	}
	cdp := observe(t, device.DimCDP, "cdp.txt").State.Neighbors
	if len(cdp) != 2 || cdp[0].LocalPort != "Ethernet1/49" || cdp[0].RemotePort != "Ethernet1/1" ||
		cdp[0].MgmtAddress != "198.51.100.1" || cdp[0].Address != "10.1.0.2" || cdp[0].Platform != "N9K-C9336C-FX2" {
		t.Errorf("cdp = %+v", cdp)
	}
}

func TestObserveRejectsAndUnknownLines(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"", "!Command: show running-config\n!Time: example"} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimConfig, body)
		if sw.Config != nil || sw.Has(device.DimConfig) {
			t.Fatal("empty configuration counted as observed")
		}
	}

	sw := &device.Switch{}
	nxos.Observe(t.Context(), sw, device.DimVPC, "% Invalid command at '^' marker.")
	if s := sw.Coverage.Status(device.DimVPC); s != evidence.StatusUnsupported {
		t.Errorf("rejected status = %s", s)
	}
	nxos.Observe(t.Context(), sw, device.DimNVEPeers, "garbage without header")
	if s := sw.Coverage.Status(device.DimNVEPeers); s != evidence.StatusPartial {
		t.Errorf("headerless status = %s", s)
	}
	nxos.Observe(t.Context(), sw, device.DimNVEPeers, "")
	if s := sw.Coverage.Status(device.DimNVEPeers); s != evidence.StatusPartial {
		t.Errorf("unexplained empty status = %s", s)
	}
	nxos.Observe(t.Context(), sw, device.DimConfig, "hostname spine")
	nxos.Observe(t.Context(), sw, device.DimNVEPeers, "")
	if !sw.Has(device.DimNVEPeers) || len(sw.Issues[device.DimNVEPeers]) != 0 {
		t.Error("known absence did not clear previous issues")
	}
}

func TestAssembleSkipsAbsentFeatures(t *testing.T) {
	t.Parallel()
	sw := nxos.Assemble(t.Context(), device.Identity{}, map[string]string{"show running-config": readFixture(t, "spine.cfg")})
	if sw.Name != "DC1-SPN01" {
		t.Errorf("name = %q", sw.Name)
	}
	if s := sw.Coverage.Status(device.DimVPC); s != evidence.StatusComplete {
		t.Errorf("absent vpc = %s", s)
	}
	if s := sw.Coverage.Status(device.DimMACs); s != evidence.StatusNotRequested {
		t.Errorf("missing macs = %s", s)
	}
}

func FuzzObserve(f *testing.F) {
	seeds := map[evidence.Dimension][]string{
		device.DimConfig:       {"leaf.cfg", "spine.cfg"},
		device.DimNVEPeers:     {"nve_peers.txt"},
		device.DimNVEVNIs:      {"nve_vni.txt"},
		device.DimBGP:          {"bgp.txt"},
		device.DimOSPF:         {"ospf.txt"},
		device.DimVPC:          {"vpc.txt", "vpc_ready.txt"},
		device.DimInterfaces:   {"interfaces.txt"},
		device.DimPortChannels: {"port_channels.txt"},
		device.DimMACs:         {"macs.txt"},
		device.DimL2Routes:     {"l2routes.txt"},
		device.DimMACIPs:       {"macip_new.txt", "macip_old.txt"},
		device.DimCDP:          {"cdp.txt"},
		device.DimLLDP:         {"lldp.txt"},
	}
	for i, p := range nxos.Probes() {
		if len(seeds[p.Dimension]) == 0 || i > 255 {
			f.Fatalf("missing seed for probe %s", p.Dimension)
		}
		for _, name := range seeds[p.Dimension] {
			f.Add(uint8(i), readFixture(f, name))
		}
	}
	f.Fuzz(func(t *testing.T, pick uint8, text string) {
		probes := nxos.Probes()
		p := probes[int(pick)%len(probes)]
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, p.Dimension, text)
		if !sw.Coverage.Status(p.Dimension).Valid() {
			t.Fatalf("invalid status for %s", p.Dimension)
		}
	})
}

func TestCountedTablesCannotBeTruncated(t *testing.T) {
	t.Parallel()
	ospf := readFixture(t, "ospf.txt")
	vpc := readFixture(t, "vpc.txt")
	firstNeighbor, _, _ := strings.Cut(ospf, "10.0.0.2 ")
	firstMember, _, _ := strings.Cut(vpc, "40    Po40")
	for _, tc := range []struct {
		dim  evidence.Dimension
		body string
	}{
		{device.DimOSPF, firstNeighbor},
		{device.DimOSPF, firstNeighbor + "\n" + strings.Replace(ospf, "VRF default", "VRF red", 1)},
		{device.DimOSPF, "OSPF Process ID 10 VRF default"},
		{device.DimVPC, firstMember},
		{device.DimVPC, "vPC domain id : 10\nPeer status: peer adjacency formed ok\nvPC keep-alive status: peer is alive"},
		{device.DimVPC, strings.Replace(vpc, "40    Po40", "10    Po40", 1)},
		{device.DimCDP, "Device ID:unknown"},
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, tc.dim, tc.body)
		if sw.Coverage.Status(tc.dim) != evidence.StatusPartial || len(sw.Issues[tc.dim]) == 0 {
			t.Errorf("%s: truncated evidence was accepted: %v", tc.dim, sw.Coverage.Status(tc.dim))
		}
	}
}

func TestCountedTablesAllowKnownEmpty(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	ctx := t.Context()
	body := "OSPF Process ID 10 VRF blue\nTotal number of neighbors: 0\n" + readFixture(t, "ospf.txt")
	nxos.Observe(ctx, sw, device.DimOSPF, body)
	if !sw.Has(device.DimOSPF) || len(sw.State.OSPF) != 2 {
		t.Fatalf("multiple VRFs: %v", sw.Issues)
	}
	zero, _, _ := strings.Cut(readFixture(t, "vpc.txt"), "vPC Peer-link status")
	nxos.Observe(ctx, sw, device.DimVPC, strings.Replace(zero, ": 2 ", ": 0 ", 1))
	if !sw.Has(device.DimVPC) || len(sw.State.VPC.Members) != 0 {
		t.Fatalf("empty domain: %v", sw.Issues)
	}
}

func TestMalformedOverlayCannotProvideCompleteConfiguration(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"vlan 100,4095",
		"vlan 100\n  vn-segment 16777216",
		"vrf context blue\n  vni -1",
		"evpn\n  vni oops l2",
		"interface nve1\n  source-interface",
		"interface nve1\n  member vni 10100-10200",
		"interface nve1\n  member vni 10100\n    mcast-group 10.0.0.1",
		"fabric forwarding anycast-gateway-mac oops",
		"system nve infra-vlans 4095",
		"vpc domain invalid",
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimConfig, "hostname leaf\n"+body+"\n")
		if sw.Configured() || len(sw.Issues[device.DimConfig]) == 0 {
			t.Errorf("invalid overlay accepted: %q", body)
		}
	}
}

func TestVPCRequiresAffirmativeStatus(t *testing.T) {
	t.Parallel()
	if !observe(t, device.DimVPC, "vpc_ready.txt").State.VPC.ReadyForAccess(10) {
		t.Fatal("healthy vPC pair was rejected")
	}
	if observe(t, device.DimVPC, "vpc.txt").State.VPC.ReadyForAccess(10) {
		t.Fatal("per-VLAN inconsistency authorized access")
	}
	sw := &device.Switch{}
	nxos.Observe(t.Context(), sw, device.DimVPC, "vPC domain id : 10\nPeer status: peer adjacency not formed ok\nvPC keep-alive status: unknown if peer is alive\nNumber of vPCs configured: 0\n")
	if v := sw.State.VPC; v == nil || v.PeerOK || v.KeepaliveOK {
		t.Fatalf("ambiguous peer status: %+v", v)
	}
}

func TestNVERejectsConflictingAndMalformedFacts(t *testing.T) {
	t.Parallel()
	for _, rows := range []string{
		"nve1 192.0.2.1 UNKNOWN",
		"nve1 fe80::1%local Up",
		"nve1 192.0.2.1 Up\nnve1 192.0.2.1 Up",
		"nve1 192.0.2.1 Up\nnve1 192.0.2.1 Down",
		"nve1 192.0.2.1 Down\nnve1 192.0.2.1 Up",
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimNVEPeers, "Interface Peer-IP State\n"+rows)
		if sw.Has(device.DimNVEPeers) || len(sw.State.NVEPeers) != 0 || len(sw.Issues[device.DimNVEPeers]) == 0 {
			t.Fatalf("accepted %q", rows)
		}
	}
	for _, rows := range []string{
		"nve1 10100 UnicastBGP Unknown CP L2 [100]",
		"nve1 10100 UnicastBGP Up CP L2 [4095]",
		"nve1 10100 UnicastBGP Up CP L2 [xyz]",
		"nve1 10100 UnicastBGP Up CP L2 [100]\nnve1 10100 UnicastBGP Down CP L2 [100]",
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimNVEVNIs, "Interface VNI State\n"+rows)
		if sw.Has(device.DimNVEVNIs) || len(sw.State.NVEVNIs) != 0 || len(sw.Issues[device.DimNVEVNIs]) == 0 {
			t.Fatalf("accepted %q", rows)
		}
	}
}

func TestFailedRetryClearsPriorAnswer(t *testing.T) {
	t.Parallel()
	cmd := "show nve peers"
	c := capture.Capture{Outputs: []capture.Output{
		{Command: cmd, Raw: "Interface Peer-IP State\nnve1 192.0.2.2 Up"},
		{Command: cmd, Failure: failure.CodeUnreachable},
	}}
	if _, ok := nxos.Outputs(t.Context(), c)[cmd]; ok {
		t.Fatal("failed retry retained successful answer")
	}
}

func TestControllerLocalAddressesDoNotBecomeForwardingEvidence(t *testing.T) {
	t.Parallel()
	for dim, raw := range map[evidence.Dimension]string{
		device.DimMACIPs: "Topology MAC Address Host IP Prod Flags Seq No Next-Hops\n100 AABC.0000.DDEF fe80::1%private HMM L 0 Local",
		device.DimMACs:   "VLAN MAC Address Type age Secure NTFY Ports\nC 100 5254.00aa.0001 dynamic NA F F nve1(fe80::1%private)",
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, dim, raw)
		if sw.Has(dim) || len(sw.State.MACs)+len(sw.State.MACIPs) > 0 {
			t.Fatalf("unusable address retained in %s", dim)
		}
	}
}

func TestLLDPCompleteness(t *testing.T) {
	t.Parallel()
	raw := readFixture(t, "lldp.txt")
	for _, tc := range []struct {
		body     string
		complete bool
	}{
		{raw, true}, {"Total entries displayed: 0", true},
		{strings.Split(raw, "Total entries")[0], false},
		{strings.Replace(raw, "displayed: 1", "displayed: 2", 1), false},
		{strings.Replace(raw, "Local Port id:", "Unknown:", 1), false},
	} {
		var sw device.Switch
		nxos.Observe(t.Context(), &sw, device.DimLLDP, tc.body)
		if sw.Has(device.DimLLDP) != tc.complete {
			t.Fatalf("unexpected coverage for %q", tc.body)
		}
	}
}
