package reach_test

import (
	"errors"
	"testing"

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
		sw := &device.Switch{Identity: device.Identity{Name: "leaf-" + vrf}, Config: &device.Config{Interfaces: map[string]device.Interface{"Vlan10": {VRF: vrf}}}}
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
