package capacity_test

import (
	"fmt"
	"testing"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
)

func ports(n int) *device.Switch {
	sw := &device.Switch{Config: device.NewConfig()}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimInterfaces, evidence.StatusComplete).With(device.DimMACs, evidence.StatusComplete)
	for i := range n {
		name := fmt.Sprintf("Ethernet1/%d", i+1)
		sw.Config.Interfaces[name] = device.Interface{Name: name, Kind: device.KindEthernet}
		sw.State.Interfaces = append(sw.State.Interfaces, device.InterfaceStatus{Name: name, Status: "down", Reason: "Link not connected"})
	}
	return sw
}

func TestCapacityDistinguishesIdleFromUnobserved(t *testing.T) {
	t.Parallel()
	sw := ports(4)
	sw.State.Interfaces[0].Up = true
	i := sw.Config.Interfaces["Ethernet1/2"]
	i.AccessVLAN = 100
	sw.Config.Interfaces[i.Name] = i
	sw.State.Interfaces = sw.State.Interfaces[:3]
	s := capacity.Compute("", nil, []*device.Switch{sw}, capacity.DefaultLimits()).Switches[0]
	if s.Ports.Total != 4 || s.Ports.Used != -1 || s.PortsUnknown != 1 || s.PortsUp != 1 || s.PortsReserved != 1 || s.PortsIdle != 1 {
		t.Fatalf("port usage %+v", s)
	}
}
