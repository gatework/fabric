package nxos_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestAccessAssignmentRoundTrip(t *testing.T) {
	t.Parallel()
	for _, kind := range []fabric.AttachmentKind{fabric.AttachPort, fabric.AttachPortChannel, fabric.AttachVPC} {
		for _, mode := range []fabric.PortMode{fabric.PortAccess, fabric.PortTrunk} {
			t.Run(kind.String()+"-"+mode.String(), func(t *testing.T) {
				t.Parallel()
				cfg, err := nxos.ParseConfig(t.Context(), "vlan 100,200\ninterface Ethernet1/1\n  switchport\n"+
					"  switchport mode trunk\n  switchport trunk allowed vlan 100,300\n  switchport trunk native vlan 300\n")
				if err != nil {
					t.Fatal(err)
				}
				sw := &fabric.Switch{Name: "A", Role: fabric.RoleOOB}
				p := &fabric.AccessPolicy{STP: "edge"}
				a := &fabric.Attachment{Kind: kind, Mode: new(mode), Switch: "A", Description: "server", Networks: []fabric.VLAN{100}, Access: p}
				if mode == fabric.PortTrunk {
					a.Networks = append(a.Networks, 200)
					p.NativeVLAN = 100
				}
				if kind == fabric.AttachPort {
					a.Interface = "Ethernet1/1"
				} else {
					a.PortChannel = 10
					a.Members = map[string][]string{"A": {"Ethernet1/1"}}
					if kind == fabric.AttachVPC {
						a.Members["B"] = []string{"Ethernet1/9"}
					}
					p.MemberDescriptions = map[string]map[string]string{"A": {"Ethernet1/1": "server-NIC1"}}
					p.ChannelMode = "static"
				}
				r := &fabric.Region{Switches: []*fabric.Switch{sw}, Attachments: []*fabric.Attachment{a}}
				d := plan.Compile(r, sw)
				if len(d.Features) != 0 || len(d.VLANs) != 0 || d.BGP != nil || len(d.OSPF) != 0 || d.NVE != nil {
					t.Fatalf("unrelated infrastructure: %+v", d)
				}
				if err := plan.CheckAccessVLANs(r, sw, cfg); err != nil {
					t.Fatal(err)
				}
				ops := plan.Diff(d, cfg, plan.Options{})
				if err := plan.Converges(d, cfg, ops, plan.Options{}); err != nil {
					t.Fatal(err)
				}
				if err := nxos.VerifyAccessCommands(t.Context(), cfg, ops); err != nil {
					t.Fatal(err)
				}
				body, err := nxos.RenderConfig(ops)
				if err != nil {
					t.Fatal(err)
				}
				after, err := plan.Simulate(cfg, ops)
				if err != nil {
					t.Fatal(err)
				}
				port := after.Interfaces["Ethernet1/1"]
				if mode == fabric.PortTrunk && (port.TrunkAllowed == nil || port.TrunkAllowed.Compact() != "100,200" || port.NativeVLAN != 100) {
					t.Fatalf("trunk lost exact settings: %+v", port)
				}
				if kind != fabric.AttachPort && (port.STPPortType != "" || port.Description != "server-NIC1" ||
					strings.Contains(body, "channel-group 10 mode") || strings.Count(body, "spanning-tree port type edge") != 1) {
					t.Fatalf("incorrect member settings: %s", body)
				}
				cfg.VLANs[100] = device.VLAN{Suspended: true}
				if err := plan.CheckAccessVLANs(r, sw, cfg); err == nil {
					t.Error("accepted suspended VLAN")
				}
			})
		}
	}
}

func TestAccessEvidence(t *testing.T) {
	t.Parallel()
	cfg, err := nxos.ParseConfig(t.Context(), "vlan 11,13\n  state suspend\ninterface Eth1/1\n  no switchport\n  speed auto\n  switchport trunk allowed vlan garbage\n  spanning-tree bpdufilter enable\n")
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.Interfaces["Ethernet1/1"]
	if !cfg.VLANs[11].Unavailable() || !cfg.VLANs[13].Unavailable() || !i.Routed {
		t.Fatalf("missing constraints: %+v", i)
	}
	for _, family := range []string{"speed", "switchport trunk allowed vlan", "spanning-tree bpdufilter"} {
		if !slices.Contains(i.Unsupported, family) {
			t.Errorf("missing %s from %v", family, i.Unsupported)
		}
	}
	const header = "VLAN MAC Address Type age Secure NTFY Ports\n"
	for _, x := range []struct {
		body     string
		complete bool
	}{
		{"", false}, {header, true}, {header + "* 100 5254.00aa.0001 dynamic 0 F F vPC Peer-Link(R)", true},
		{header + "* 100 5254.00aa.0001 dynamic 0 F F unknown-destination", false},
		{"unexpected row\n" + header, false},
	} {
		sw := &device.Switch{}
		nxos.Observe(t.Context(), sw, device.DimMACs, x.body)
		if sw.Has(device.DimMACs) != x.complete {
			t.Errorf("MAC completeness for %q = %t", x.body, sw.Has(device.DimMACs))
		}
	}
	sw := &device.Switch{}
	nxos.Observe(t.Context(), sw, device.DimInterfaces, "")
	if sw.Has(device.DimInterfaces) {
		t.Error("blank interface table accepted")
	}
}
