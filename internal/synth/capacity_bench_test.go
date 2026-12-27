package synth_test

import (
	"fmt"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/netops/v2/evidence"
)

func BenchmarkCapacityPorts(b *testing.B) {
	for _, n := range []int{128, 512, 2048} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			sw := &device.Switch{Config: device.NewConfig()}
			sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimInterfaces, evidence.StatusComplete).With(device.DimMACs, evidence.StatusComplete)
			for i := range n {
				name := fmt.Sprintf("Ethernet1/%d", i+1)
				sw.Config.Interfaces[name] = device.Interface{Name: name, Kind: device.KindEthernet}
				sw.State.Interfaces = append(sw.State.Interfaces, device.InterfaceStatus{Name: name, Up: true, Status: "up"})
			}
			switches := []*device.Switch{sw}
			limits := capacity.DefaultLimits()
			b.ReportAllocs()
			for b.Loop() {
				capacity.Compute("r", nil, switches, limits)
			}
		})
	}
}
