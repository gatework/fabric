package provision_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/provision"
)

func templateSwitch(name, source, dest string) *device.Switch {
	sw := &device.Switch{Identity: device.Identity{Name: name}, Config: device.NewConfig()}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
	sw.Config.VPC = &device.VPCDomain{ID: 1, KeepaliveSource: source, KeepaliveDest: dest}
	for n := 1; n <= 6; n++ {
		port := fmt.Sprintf("Ethernet1/%d", n)
		po := fabric.PortChannelName(n)
		i := device.Interface{Name: port, Kind: device.KindEthernet, Layer2: true, AccessVLAN: 100}
		if n%2 == 0 {
			i.Mode, i.AccessVLAN, i.NativeVLAN = fabric.PortTrunk, 0, 101
			i.TrunkAllowed = set.New(set.Range[uint16]{Min: 100, Max: 102})
		}
		if n > 2 {
			i.Name, i.Kind = po, device.KindPortChannel
			if n > 4 {
				i.VPC = n
			}
			i.STPPortType = "edge"
			sw.Config.Interfaces[po] = i
			i = device.Interface{Name: port, Kind: device.KindEthernet, ChannelGroup: n, ChannelMode: "active", Description: "old server"}
		}
		sw.Config.Interfaces[port] = i
	}
	return sw
}

func TestTemplateSamplesResolveMembersAndBothPeers(t *testing.T) {
	t.Parallel()
	a := templateSwitch("leaf-a", "192.0.2.1", "192.0.2.2")
	b := templateSwitch("leaf-b", "192.0.2.2", "192.0.2.1")
	catalog, err := provision.DiscoverPortStyles(nil, []*device.Switch{b, a})
	if err != nil {
		t.Fatal(err)
	}
	styles := catalog.Styles()
	if len(styles) != 6 {
		t.Fatalf("styles=%+v", styles)
	}
	for _, style := range styles {
		want := 2
		if style.Settings.Kind == "vpc" {
			want = 1
		}
		if style.Samples != want || len(style.Settings.Issues) != 0 {
			t.Fatalf("style=%+v", style)
		}
	}
	sheet, err := catalog.Select([]string{"leaf-b:Eth1/6", "leaf-a:Po6"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range sheet.Links {
		if l.Kind != "vpc" || len(l.Members) != 2 || l.STP != "edge" || l.MemberSTP != "" || l.NativeVLAN != 101 || l.VLANs != "100-102" || l.ChannelMode != "active" {
			t.Fatalf("link=%+v", l)
		}
		for _, m := range l.Members {
			if m.Port != "" || m.Description != "" {
				t.Fatalf("new connection copied original member: %+v", m)
			}
		}
	}
}

func TestTemplateExcludesInfrastructureAndReportsDifferences(t *testing.T) {
	t.Parallel()
	a := templateSwitch("leaf-a", "192.0.2.1", "192.0.2.2")
	b := templateSwitch("leaf-b", "192.0.2.2", "192.0.2.1")
	p := b.Config.Interfaces["port-channel6"]
	p.MTU, p.Unsupported = 9000, []string{"speed"}
	b.Config.Interfaces[p.Name] = p
	a.Config.Interfaces["port-channel2"] = device.Interface{Name: "port-channel2", Kind: device.KindPortChannel, Layer2: true, PeerLink: true}
	a.Config.Interfaces["Ethernet1/7"] = device.Interface{Name: "Ethernet1/7", Kind: device.KindEthernet, ChannelGroup: 2}
	catalog, err := provision.DiscoverPortStyles(nil, []*device.Switch{a, b})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"leaf-a:Po2", "leaf-a:Eth1/7"} {
		if _, err := catalog.Select([]string{ref}, nil); err == nil {
			t.Fatal(ref)
		}
	}
	sheet, err := catalog.Select([]string{"leaf-b:Po6"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	issues := sheet.Links[0].Issues
	if !slices.ContainsFunc(issues, func(s string) bool {
		return strings.Contains(s, "leaf-b:port-channel6") && strings.Contains(s, "speed")
	}) ||
		!slices.ContainsFunc(issues, func(s string) bool { return strings.Contains(s, "MTU") }) {
		t.Fatal(issues)
	}
}

func ExampleDiscoverPortStyles() {
	sw := templateSwitch("leaf-a", "192.0.2.1", "192.0.2.2")
	catalog, err := provision.DiscoverPortStyles(nil, []*device.Switch{sw})
	if err != nil {
		fmt.Println(err)
		return
	}
	sheet, err := catalog.Select([]string{"leaf-a:Eth1/3"}, nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	link := sheet.Links[0]
	fmt.Println(link.Kind, link.Mode, link.VLANs)
	// Output: port-channel access 100
}
