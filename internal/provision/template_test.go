package provision_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/provision"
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
			i.TrunkAllowed = new(set.New(set.Range[uint16]{Min: 100, Max: 102}))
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

func TestTemplateManagementKeepaliveAndPortAliases(t *testing.T) {
	t.Parallel()
	a := templateSwitch("a", "", "192.0.2.2")
	b := templateSwitch("b", "", "192.0.2.1")
	a.Mgmt = netip.MustParseAddr("192.0.2.1")
	b.Mgmt = netip.MustParseAddr("192.0.2.2")
	a.Config.VPC.KeepaliveVRF = "management"
	b.Config.VPC.KeepaliveVRF = "management"
	in := &fabric.Intent{Regions: []*fabric.Region{{Links: []*fabric.Link{{A: fabric.LinkEnd{Switch: "a", Interface: "Eth1/1"}}}}}}
	c, err := provision.DiscoverPortStyles(in, []*device.Switch{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Select([]string{"a:Ethernet1/1"}, nil); err == nil {
		t.Fatal("uplink alias included in template catalog")
	}
	sheet, err := c.Select([]string{"a:Po5"}, nil)
	if err != nil || len(sheet.Links[0].Members) != 2 || len(sheet.Links[0].Issues) > 0 {
		t.Fatalf("management default source: %v %v", sheet, err)
	}
	b.Config.VPC.KeepaliveVRF = "other"
	c, err = provision.DiscoverPortStyles(in, []*device.Switch{a, b})
	if err != nil {
		t.Fatal(err)
	}
	sheet, err = c.Select([]string{"a:Po5"}, nil)
	if err != nil || len(sheet.Links[0].Issues) == 0 {
		t.Fatalf("unproven nonmanagement peer: %v %v", sheet, err)
	}
}

func TestTemplatePeerIdentityAndRegion(t *testing.T) {
	t.Parallel()
	a := templateSwitch("a", "2001:db8:0::1", "2001:db8::2")
	b := templateSwitch("b", "2001:db8:0::2", "2001:db8::1")
	c := templateSwitch("c", "2001:db8::1", "2001:db8::2")
	d := templateSwitch("d", "2001:db8::2", "2001:db8::1")
	in := &fabric.Intent{Regions: []*fabric.Region{
		{Name: "first", Switches: []*fabric.Switch{{Name: "a"}, {Name: "b"}}},
		{Name: "second", Switches: []*fabric.Switch{{Name: "c"}, {Name: "d"}}},
	}}
	check := func(switches []*device.Switch, matches bool) {
		t.Helper()
		catalog, err := provision.DiscoverPortStyles(in, switches)
		if err != nil {
			t.Fatal(err)
		}
		sheet, err := catalog.Select([]string{"a:Po5"}, nil)
		if err != nil || (len(sheet.Links[0].Issues) == 0) != matches {
			t.Fatalf("pair match %t: %+v %v", matches, sheet, err)
		}
	}
	check([]*device.Switch{a, b, c, d}, true)
	check([]*device.Switch{a, d}, false)
	a.Config.VPC.KeepaliveSource, a.Config.VPC.KeepaliveDest = "bad-source", "bad-dest"
	b.Config.VPC.KeepaliveSource, b.Config.VPC.KeepaliveDest = "bad-dest", "bad-source"
	check([]*device.Switch{a, b}, false)
}
