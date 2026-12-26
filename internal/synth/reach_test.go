package synth_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/reach"
	"github.com/gatework/fabric/internal/topology"
)

func fabricOf(t *testing.T, switches []*device.Switch) reach.Fabric {
	t.Helper()
	f := small()
	r := f.Intent.Regions[0]
	return reach.Fabric{
		Index:    endpoint.Build([]endpoint.Region{{Name: r.Name, Switches: switches}}),
		Switches: switches,
		Audits:   []topology.Audit{topology.Run(r, switches)},
	}
}

// hosts returns a local host of LEF001 and one of another leaf in the
// same VLAN.
func hosts(t *testing.T, x *endpoint.Index, switches []*device.Switch) (string, string) {
	t.Helper()
	var first endpoint.Location
	for _, sw := range switches {
		for _, m := range sw.State.MACs {
			if m.RemoteVTEP != "" || m.VLAN == 0 {
				continue
			}
			res := x.Lookup(string(m.MAC))
			if len(res.Attached) == 0 {
				continue
			}
			l := res.Attached[0]
			switch {
			case first.Switch == "" && l.Switch == "R00-LEF001":
				first = l
			case first.Switch != "" && l.Switch != first.Switch && l.VLAN == first.VLAN && !strings.HasPrefix(l.Switch, "R00-LEF002"):
				return string(first.MAC), string(l.MAC)
			}
		}
	}
	t.Fatal("no pair of hosts in one VLAN on two leaves")
	return "", ""
}

func TestTraceBridgedPath(t *testing.T) {
	t.Parallel()
	switches := assemble(small())
	fab := fabricOf(t, switches)
	a, b := hosts(t, fab.Index, switches)
	tr, err := fab.Trace(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Mode != reach.ModeBridged || tr.Verdict != topology.VerdictOK || len(tr.Spines) != 2 {
		t.Fatalf("trace = %+v", tr)
	}
}

func TestTraceFindsTheBreak(t *testing.T) {
	t.Parallel()
	f := small()
	switches := assemble(f)
	fab := fabricOf(t, switches)
	a, b := hosts(t, fab.Index, switches)
	tr, _ := fab.Trace(a, b)
	// The ingress VTEP loses its route to the destination.
	leaf := outputsOf(f, "R00-LEF001")
	for cmd, out := range leaf {
		var kept []string
		for line := range strings.SplitSeq(out, "\n") {
			if !strings.Contains(line, string(tr.To.MAC)) {
				kept = append(kept, line)
			}
		}
		leaf[cmd] = strings.Join(kept, "\n")
	}
	switches = assemble(f)
	tr, err := fabricOf(t, switches).Trace(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Verdict != topology.VerdictFail || tr.Break == nil || !strings.HasPrefix(tr.Break.Step, "EVPN R00-LEF001") {
		t.Fatalf("break = %+v, hops %+v", tr.Break, tr.Hops)
	}
}

func TestTraceUnknownEndpoint(t *testing.T) {
	t.Parallel()
	switches := assemble(small())
	if _, err := fabricOf(t, switches).Trace("5254.dead.beef", "10.0.0.1"); err == nil {
		t.Fatal("unknown endpoint traced")
	}
}

func TestTraceBreaksOnAnUnderlayBelowStandardFrames(t *testing.T) {
	t.Parallel()
	f := small()
	switches := assemble(f)
	a, b := hosts(t, fabricOf(t, switches).Index, switches)
	// Every fabric link at 1500: consistent, but too small for VXLAN.
	for _, out := range f.Outputs {
		out["show running-config"] = strings.ReplaceAll(out["show running-config"], "mtu 9216", "mtu 1500")
	}
	tr, err := fabricOf(t, assemble(f)).Trace(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Break == nil || !strings.HasPrefix(tr.Break.Step, "MTU") {
		t.Fatalf("break = %+v", tr.Break)
	}
}

func TestUnknownForwardingModeCannotPass(t *testing.T) {
	t.Parallel()
	var switches []*device.Switch
	for i, vlan := range []fabric.VLAN{100, 200} {
		name := fmt.Sprintf("leaf%d", i)
		port := "Ethernet1/1"
		vni := fabric.VNI(10000 + vlan)
		sw := &device.Switch{Identity: device.Identity{Name: name}, Config: device.NewConfig()}
		sw.Config.VLANs[vlan] = device.VLAN{VNI: vni}
		sw.Config.Interfaces[port] = device.Interface{Name: port, Kind: device.KindEthernet, Layer2: true, AccessVLAN: vlan}
		sw.State.Interfaces = []device.InterfaceStatus{{Name: port, Up: true, Status: "up"}}
		sw.State.MACs = []device.MACEntry{{MAC: fabric.MAC(fmt.Sprintf("0000.0000.000%d", i)), VLAN: vlan, Port: port}}
		sw.State.NVEVNIs = []device.NVEVNI{{VNI: vni, Up: true}}
		for _, d := range []evidence.Dimension{device.DimConfig, device.DimInterfaces, device.DimNVEVNIs, device.DimMACs} {
			sw.Coverage = sw.Coverage.With(d, evidence.StatusComplete)
		}
		switches = append(switches, sw)
	}
	fab := reach.Fabric{Index: endpoint.Build([]endpoint.Region{{Name: "r", Switches: switches}}), Switches: switches}
	tr, err := fab.Trace("0000.0000.0000", "0000.0000.0001")
	if err != nil || tr.Mode != reach.ModeUnknown || tr.Verdict != topology.VerdictUnknown {
		t.Fatalf("%+v %v", tr, err)
	}
}

func addGateways(sws []*device.Switch) {
	for _, sw := range sws {
		if sw.Role == fabric.RoleLeaf {
			for _, svi := range []string{"Vlan100", "Vlan101"} {
				sw.State.Interfaces = append(sw.State.Interfaces, device.InterfaceStatus{Name: svi, Status: "up", Up: true})
			}
		}
	}
}

func TestTraceRequiresBothOperationalGateways(t *testing.T) {
	t.Parallel()
	sws := assemble(small())
	trace := func(want topology.Verdict) {
		t.Helper()
		tr, err := fabricOf(t, sws).Trace("10.0.10.2", "10.0.11.6")
		if err != nil || tr.Mode != reach.ModeRouted || tr.Verdict != want {
			t.Fatalf("gateway evidence: %v %s, want %s (%v)", err, tr.Verdict, want, tr.Hops)
		}
	}
	trace(topology.VerdictUnknown)
	addGateways(sws)
	trace(topology.VerdictOK)
}

func TestTraceRequiresTheApplicableEVPNTable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		to     string
		dim    evidence.Dimension
		status evidence.Status
		want   topology.Verdict
	}{
		{"10.0.10.6", device.DimL2Routes, evidence.StatusPartial, topology.VerdictUnknown},
		{"10.0.10.6", device.DimL2Routes, evidence.StatusComplete, topology.VerdictFail},
		{"10.0.11.6", device.DimMACIPs, evidence.StatusPartial, topology.VerdictUnknown},
		{"10.0.11.6", device.DimMACIPs, evidence.StatusComplete, topology.VerdictFail},
	} {
		sws := assemble(small())
		addGateways(sws)
		for _, sw := range sws {
			if sw.Name != "R00-LEF001" {
				continue
			}
			sw.Coverage = sw.Coverage.With(tc.dim, tc.status)
			// Preserve the remote FDB entry and the other EVPN table.
			if tc.status.Complete() {
				if tc.dim == device.DimL2Routes {
					sw.State.L2Routes = nil
				} else {
					sw.State.MACIPs = slices.DeleteFunc(sw.State.MACIPs, func(e device.MACIPRoute) bool { return e.Producer == "BGP" })
				}
			}
		}
		f := fabricOf(t, sws)
		// Resolve the source via the FDB even when its MAC-IP table is partial.
		src := f.Index.Lookup("10.0.10.2").MACs[0]
		tr, err := f.Trace(string(src), tc.to)
		if err != nil || tr.Verdict != tc.want {
			t.Errorf("%s %s: %v %s (%v)", tc.dim, tc.status, err, tr.Verdict, tr.Break)
		}
	}
}

func TestTraceRejectsContradictoryVNIAndUnverifiedGateway(t *testing.T) {
	t.Parallel()
	for _, edit := range []func(*device.Switch){
		func(sw *device.Switch) { sw.State.NVEVNIs[0].Layer = "L3" },
		func(sw *device.Switch) { sw.State.NVEVNIs[0].Domain = "333" },
		func(sw *device.Switch) {
			sw.State.Interfaces = append(sw.State.Interfaces, device.InterfaceStatus{Name: "Vlan100", Status: "down"})
		},
		func(sw *device.Switch) {
			v := sw.Config.VRFs["PROD"]
			v.VNI = 51000
			sw.Config.VRFs["PROD"] = v
			sw.State.NVEVNIs[len(sw.State.NVEVNIs)-1].VNI = v.VNI
		},
	} {
		sws := assemble(small())
		for _, sw := range sws {
			if sw.Name == "R00-LEF001" {
				edit(sw)
			}
		}
		tr, err := fabricOf(t, sws).Trace("10.0.10.2", "10.0.11.6")
		if err != nil || tr.Verdict != topology.VerdictFail {
			t.Errorf("unexpected trace: %v %s (%v)", err, tr.Verdict, tr.Break)
		}
	}
}

func TestUnknownUnderlayPeerCannotConfirmThePath(t *testing.T) {
	t.Parallel()
	sws := assemble(small())
	for _, sw := range sws {
		if sw.Role == fabric.RoleSpine {
			sw.Coverage = sw.Coverage.With(device.DimOSPF, evidence.StatusPartial)
		}
	}
	tr, err := fabricOf(t, sws).Trace("10.0.10.2", "10.0.10.6")
	if err != nil || tr.Verdict != topology.VerdictUnknown || len(tr.Spines) > 0 {
		t.Fatalf("unexpected ECMP: %v %s %v", err, tr.Verdict, tr.Spines)
	}
}
