package reach_test

import (
	"errors"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/fabric/internal/reach"
)

func TestRoutingScopeChoosesHistoricalAttachment(t *testing.T) {
	mac, err := fabric.ParseMAC("02:00:00:00:00:01")
	if err != nil {
		t.Fatal(err)
	}
	var switches []*device.Switch
	for _, vrf := range []string{"blue", "red"} {
		sw := &device.Switch{Name: "leaf-" + vrf, Config: &device.Config{Interfaces: map[string]device.Interface{"Vlan10": {VRF: vrf}}}}
		sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
		sw.State.MACs = []device.MACEntry{{VLAN: 10, MAC: mac, Type: "dynamic", Port: "Ethernet1/12"}}
		switches = append(switches, sw)
	}
	x := reach.Fabric{Index: endpoint.Build([]endpoint.Region{{Name: "campus", Switches: switches}}), Switches: switches}
	if rows := x.Candidates(string(mac), "").Attached; len(rows) != 2 {
		t.Fatalf("unscoped candidates: %+v", rows)
	}
	if _, err := x.Trace(string(mac), string(mac)); !errors.Is(err, reach.ErrAmbiguous) {
		t.Fatalf("unscoped trace: %v", err)
	}
	for _, v := range []string{"red", "blue"} {
		if rows := x.Candidates(string(mac), v).Attached; len(rows) != 1 || rows[0].Switch != "leaf-"+v {
			t.Fatalf("%s: %+v", v, rows)
		}
	}
	if _, err := x.TraceScoped(string(mac), string(mac), "unknown", "red"); !errors.Is(err, reach.ErrIncomplete) {
		t.Fatalf("missing VRF: %v", err)
	}
}

func TestSameVNIInDifferentRegionsIsNotBridged(t *testing.T) {
	t.Parallel()
	var regions []endpoint.Region
	var switches []*device.Switch
	macs := []fabric.MAC{"0000.0000.0001", "0000.0000.0002"}
	for i, name := range []string{"west", "east"} {
		sw := &device.Switch{Name: "leaf-" + name, Region: name,
			Config: &device.Config{VLANs: map[fabric.VLAN]device.VLAN{10: {VNI: 10010}}}}
		sw.Coverage = sw.Coverage.With(device.DimMACs, evidence.StatusComplete)
		sw.State.MACs = []device.MACEntry{{VLAN: 10, MAC: macs[i], Port: "Ethernet1/2"}}
		regions = append(regions, endpoint.Region{Name: name, Switches: []*device.Switch{sw}})
		switches = append(switches, sw)
	}
	f := reach.Fabric{Index: endpoint.Build(regions), Switches: switches}
	got, err := f.Trace(string(macs[0]), string(macs[1]))
	if err != nil || got.Mode != reach.ModeUnknown {
		t.Fatalf("cross-region trace %+v/%v", got, err)
	}
}
