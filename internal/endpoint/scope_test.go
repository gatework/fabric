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
