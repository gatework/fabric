package synth_test

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/gatework/netops/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/provision"
)

func accessSwitch(ports int) *device.Switch {
	s := &device.Switch{Identity: device.Identity{Name: "oob", Mgmt: netip.MustParseAddr("192.0.2.8"), Role: fabric.RoleOOB}, Config: device.NewConfig()}
	s.Config.Hostname = s.Name
	s.Config.VLANs[100] = device.VLAN{}
	for _, dim := range []evidence.Dimension{device.DimConfig, device.DimInterfaces, device.DimMACs, device.DimPortChannels} {
		s.Coverage = s.Coverage.With(dim, evidence.StatusComplete)
	}
	for i := range ports {
		port := fmt.Sprintf("Ethernet1/%d", i+1)
		s.Config.Interfaces[port] = device.Interface{Name: port, Kind: device.KindEthernet}
		s.State.Interfaces = append(s.State.Interfaces, device.InterfaceStatus{Name: port, Status: "down", Reason: "Link not connected"})
	}
	return s
}

func BenchmarkAssignmentBatch(b *testing.B) {
	for _, n := range []int{32, 128} {
		sw := accessSwitch(n)
		in := &fabric.Intent{Schema: fabric.IntentSchema, Regions: []*fabric.Region{{Name: "management", Switches: []*fabric.Switch{{Name: sw.Name, Role: sw.Role, Mgmt: fabric.AddrOf(sw.Mgmt)}}}}}
		obs := provision.NewObservation([]*device.Switch{sw})
		for _, mode := range []string{"named", "auto"} {
			var sheet provision.AssignmentSheet
			for i := range n {
				port := "auto"
				if mode == "named" {
					port = fmt.Sprintf("Ethernet1/%d", i+1)
				}
				sheet.Links = append(sheet.Links, provision.AccessLink{Server: fmt.Sprintf("server%d", i), ID: "bmc", VLANs: "100", Members: []provision.AccessMember{{Switch: sw.Name, Port: port}}})
			}
			b.Run(fmt.Sprintf("%s/%d", mode, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					_, result, err := provision.Apply(in, sheet, obs)
					if err != nil || len(result.Wiring) != n {
						b.Fatalf("resolved %d of %d links: %v", len(result.Wiring), n, err)
					}
				}
			})
		}
	}
}

func BenchmarkDiscoverPortStyles(b *testing.B) {
	for _, n := range []int{48, 192} {
		s := accessSwitch(n)
		for i := range n {
			group := i/2 + 1
			name := fmt.Sprintf("Ethernet1/%d", i+1)
			s.Config.Interfaces[name] = device.Interface{Name: name, Kind: device.KindEthernet, ChannelGroup: group, ChannelMode: "active"}
			po := fabric.PortChannelName(group)
			s.Config.Interfaces[po] = device.Interface{Name: po, Kind: device.KindPortChannel, Layer2: true, AccessVLAN: 100}
		}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				catalog, err := provision.DiscoverPortStyles(nil, []*device.Switch{s})
				if err != nil {
					b.Fatal(err)
				}
				styles := catalog.Styles()
				if len(styles) != 1 || styles[0].Samples != n/2 {
					b.Fatalf("expected %d two-member samples", n/2)
				}
			}
		})
	}
}
