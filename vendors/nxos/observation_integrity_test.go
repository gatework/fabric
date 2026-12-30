package nxos_test

import (
	"context"
	"strings"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/evidence"
)

func TestObserveInvalidEvidence(t *testing.T) {
	t.Parallel()
	bgp := "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n"
	session := "192.0.2.20 4 65101 2 3 1 0 0 43w0d 21\n"
	ospf := readFixture(t, "ospf.txt")
	routes := "Topology Mac Address Prod Flags Seq No Next-Hops\n"
	for _, tt := range []struct {
		name string
		dim  evidence.Dimension
		text string
	}{
		{"invalid AS", device.DimBGP, bgp + strings.Replace(session, "65101", "oops", 1)},
		{"conflicting BGP", device.DimBGP, bgp + session + strings.Replace(session, "21\n", "Idle\n", 1)},
		{"unknown BGP state", device.DimBGP, bgp + strings.Replace(session, "21\n", "no-value\n", 1)},
		{"bad OSPF state", device.DimOSPF, strings.Replace(ospf, "FULL/ -", "FULLX", 1)},
		{"unknown OSPF port", device.DimOSPF, strings.Replace(ospf, "Eth1/49", "???", 1)},
		{"duplicate OSPF", device.DimOSPF, strings.Replace(strings.Replace(ospf, "10.0.0.2", "10.0.0.1", 1), "Eth1/50", "Eth1/49", 1)},
		{"bad L2 sequence", device.DimL2Routes, routes + "100 5254.00aa.0001 Local L ??? Po1"},
		{"bad L2 topology", device.DimL2Routes, routes + "bogus 5254.00aa.0001 Local L 0 Po1"},
		{"bad MAC-IP header", device.DimMACIPs, strings.Replace(readFixture(t, "macip_new.txt"), "Host IP", "unknown", 1)},
		{"bad MAC-IP sequence", device.DimMACIPs, strings.Replace(readFixture(t, "macip_old.txt"), "0          10.10.", "?          10.10.", 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sw := &device.Switch{}
			nxos.Observe(t.Context(), sw, tt.dim, tt.text)
			if sw.Has(tt.dim) || len(sw.Issues[tt.dim]) == 0 {
				t.Fatal("unreliable evidence marked complete")
			}
			if len(sw.State.BGP.Neighbors) != 0 || len(sw.State.L2Routes) != 0 || len(sw.State.MACIPs) != 0 {
				t.Fatal("untrusted row retained")
			}
			for _, n := range sw.State.OSPF {
				if n.Full {
					t.Fatal("ambiguous or malformed adjacency marked FULL")
				}
			}
		})
	}
}

func TestObserveRejectionBoundary(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	nxos.Observe(t.Context(), sw, device.DimConfig, "hostname leaf\ninterface Ethernet1/1\n  description backup not enabled\n")
	if !sw.Configured() {
		t.Fatalf("valid configuration rejected: %v", sw.Issues)
	}
	nxos.Observe(t.Context(), sw, device.DimVPC, "vPC feature not enabled")
	if sw.Coverage.Status(device.DimVPC) != evidence.StatusUnsupported {
		t.Fatal("real rejection was accepted")
	}
}

func TestObserveBoundedIssues(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{}
	nxos.Observe(t.Context(), sw, device.DimNVEPeers, "Interface Peer-IP State\n"+strings.Repeat("invalid\n", 2000))
	issues := sw.Issues[device.DimNVEPeers]
	if len(issues) != 21 || issues[20].Count != 1980 || sw.Has(device.DimNVEPeers) {
		t.Fatalf("issue samples=%d", len(issues))
	}
}

type cancelAfterChecks struct {
	context.Context
	cancel    context.CancelFunc
	remaining int
}

func (c *cancelAfterChecks) Err() error {
	c.remaining--
	if c.remaining == 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestObserveCancellationDuringParse(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sw := &device.Switch{}
	body := "Topology Mac Address Prod Flags Seq No Next-Hops\n" + strings.Repeat("100 5254.00aa.0001 Local L 1 Po1\n", 4096)
	nxos.Observe(&cancelAfterChecks{ctx, cancel, 4}, sw, device.DimL2Routes, body)
	if sw.Coverage.Status(device.DimL2Routes) != evidence.StatusFailed || len(sw.State.L2Routes) != 0 || ctx.Err() == nil {
		t.Fatal("cancelled parse published an incomplete table")
	}
}

func TestObserveContradictoryPortEvidence(t *testing.T) {
	t.Parallel()
	ready := readFixture(t, "vpc_ready.txt")
	ifs := "Ethernet VLAN Type Mode Status Reason Speed Port\nEth1/1 1 eth access up none 10G --\n"
	for _, tc := range []struct {
		name string
		dim  evidence.Dimension
		body string
	}{
		{"duplicate peer state", device.DimVPC, "Peer status: peer link is down\n" + ready},
		{"peer ID", device.DimVPC, strings.Replace(ready, "1     Po100", "?     Po100", 1)},
		{"member port", device.DimVPC, strings.Replace(ready, "10    Po10", "10    bad!", 1)},
		{"member state", device.DimVPC, strings.Replace(ready, "up     success", "??     success", 1)},
		{"unknown status", device.DimInterfaces, strings.Replace(ifs, "up", "??", 1)},
		{"duplicate status", device.DimInterfaces, ifs + "Ethernet1/1 1 eth access down not-connected 10G --\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sw device.Switch
			nxos.Observe(t.Context(), &sw, tc.dim, tc.body)
			if sw.Has(tc.dim) || len(sw.Issues[tc.dim]) == 0 || len(sw.State.Interfaces) != 0 {
				t.Fatal("malformed or conflicting evidence was trusted")
			}
		})
	}
}

func TestRouteNextHopEvidence(t *testing.T) {
	t.Parallel()
	const header = "Topology MAC Prod Flags Seq NextHop\n"
	const sibling = "100 5254.00aa.0001 Local L 1 Eth1/2\n"
	for _, tc := range []struct {
		name, route string
		count       int
	}{
		{"label", "BGP -- 1 192.0.2.8 (Label: 10100)", 1},
		{"ecmp", "BGP -- 1 192.0.2.8,192.0.2.9", 2},
		{"labeled ecmp", "BGP -- 1 192.0.2.8 (Label: 10100), 192.0.2.9 (Label: 10100)", 2},
		{"IPv6", "BGP -- 1 2001:db8::a (Label: 10100)", 1},
		{"local", "Local L 0 Po1", 1},
		{"hmm", "HMM L 0 Local", 1},
		{"incomplete ECMP", "BGP -- 1 192.0.2.8,bad-hop", 0},
		{"trailing comma", "BGP -- 1 192.0.2.8,", 0},
		{"no address", "BGP -- 1 (Label: 10100)", 0},
		{"open label", "BGP -- 1 192.0.2.8 (Label: 10100", 0},
		{"bad label", "BGP -- 1 192.0.2.8 (Label: invalid)", 0},
		{"invalid VTEP", "BGP -- 1 0.0.0.0", 0},
		{"interface as VTEP", "BGP -- 1 Eth1/2", 0},
		{"invalid port", "Local L 1 Eth1/2junk", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sw device.Switch
			nxos.Observe(t.Context(), &sw, device.DimL2Routes, header+sibling+"101 5254.00aa.0002 "+tc.route+"\n")
			rows := sw.State.L2Routes
			if len(rows) == 0 || rows[0].NextHops[0] != "Eth1/2" {
				t.Fatal("missing verified sibling")
			}
			if tc.count == 0 {
				if len(rows) != 1 || sw.Coverage.Status(device.DimL2Routes) != evidence.StatusPartial || len(sw.Issues[device.DimL2Routes]) != 1 {
					t.Fatal("untrusted row accepted")
				}
			} else if len(rows) != 2 || len(rows[1].NextHops) != tc.count || !sw.Has(device.DimL2Routes) {
				t.Fatal("missing verified next hop")
			}
		})
	}
	for _, name := range []string{"macip_old.txt", "macip_new.txt"} {
		var sw device.Switch
		body := strings.Replace(readFixture(t, name), "10.0.1.200", "bad-hop", 1)
		nxos.Observe(t.Context(), &sw, device.DimMACIPs, body)
		if sw.Coverage.Status(device.DimMACIPs) != evidence.StatusPartial {
			t.Errorf("%s: did not mark invalid next hop", name)
		}
		for _, r := range sw.State.MACIPs {
			if r.Producer != "HMM" {
				t.Errorf("%s: retained invalid row", name)
			}
		}
	}
}
