package nxos_test

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func physicalPair(t *testing.T) *fabric.Region {
	t.Helper()
	r := intentRegion(t)
	pair := r.VPCPairs[0]
	pair.PeerLink, pair.PortChannel = fabric.PeerLinkPhysical, 99
	for i := range pair.Members {
		pair.Members[i].PeerLinkPorts = []string{"Ethernet1/47"}
		sw, _ := r.Switch(pair.Members[i].Switch)
		sw.VTEP = sw.RouterID
	}
	return r
}

func TestDay0PhysicalPeerLinkAndSharedLoopback(t *testing.T) {
	t.Parallel()
	r := physicalPair(t)
	vpc := r.Attachments[len(r.Attachments)-1]
	vpc.Access = &fabric.AccessPolicy{NativeVLAN: 200}
	for _, member := range r.VPCPairs[0].Members {
		sw, _ := r.Switch(member.Switch)
		d := plan.Compile(r, sw)
		text, err := nxos.Day0(d)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := nxos.ParseConfig(t.Context(), text)
		if err != nil {
			t.Fatal(err)
		}
		lo := cfg.Interfaces["loopback0"]
		if cfg.NVE.SourceInterface != lo.Name || len(lo.Secondary) != 1 || lo.Secondary[0].Addr() != r.VPCPairs[0].AnycastVTEP.Addr {
			t.Fatalf("shared loopback not configured on %s", member.Switch)
		}
		for _, name := range []string{"port-channel99", "Ethernet1/47"} {
			i := cfg.Interfaces[name]
			if i.TrunkAllowed == nil || i.TrunkAllowed.Compact() != "100-101,200,300" {
				t.Fatalf("%s lacks vPC and native VLANs: %v", name, i.TrunkAllowed)
			}
			*i.TrunkAllowed = i.TrunkAllowed.Union(set.New(set.Range[uint16]{Min: 400, Max: 400}))
		}
		if ops := plan.Diff(d, cfg, plan.Options{}); len(ops) > 0 {
			t.Fatalf("unexpected changes on existing trunk %s", refs(ops))
		}
		lo.Secondary[0] = netip.MustParsePrefix("10.0.1.200/32")
		if err := plan.Safe(cfg, plan.Diff(d, cfg, plan.Options{})); !errors.Is(err, plan.ErrUnsafe) {
			t.Fatalf("online anycast VTEP change: %v", err)
		}
	}
}

func TestDay0RejectsUnknownPeerLinkVLANsAndOverlap(t *testing.T) {
	t.Parallel()
	r := physicalPair(t)
	sw, _ := r.Switch("DC1-LEF01")
	r.Attachments = nil
	if text, err := nxos.Day0(plan.Compile(r, sw)); !errors.Is(err, plan.ErrPrerequisite) || text != "" {
		t.Fatalf("peer link with no VLAN evidence: %v", err)
	}
	r = intentRegion(t)
	sw, _ = r.Switch("DC1-LEF01")
	d := plan.Compile(r, sw)
	d.Interfaces["loopback2"] = d.Interfaces["loopback0"]
	if text, err := nxos.Day0(d); !errors.Is(err, plan.ErrUnsafe) || text != "" {
		t.Fatalf("duplicate loopback accepted: %v", err)
	}
}

func TestMulticastRequiresKnownGroup(t *testing.T) {
	t.Parallel()
	r := intentRegion(t)
	r.Fabric.Replication = fabric.ReplicationMulticast
	sw, _ := r.Switch("DC1-LEF01")
	d := plan.Compile(r, sw)
	if text, err := nxos.Day0(d); !errors.Is(err, plan.ErrPrerequisite) || text != "" {
		t.Fatalf("group-less multicast day0: %v", err)
	}
	cfg := device.NewConfig()
	cfg.NVE = &device.NVE{Name: "nve1", Members: map[fabric.VNI]device.NVEMember{}}
	for vni := range d.EVPN {
		cfg.NVE.Members[vni] = device.NVEMember{McastGroup: "239.1.1.2"}
	}
	if err := d.ValidateTarget(cfg); err != nil {
		t.Fatal(err)
	}
	cmds, err := nxos.RenderConfig(plan.Diff(d, cfg, plan.Options{}))
	if err != nil || strings.Contains(cmds, "mcast-group") {
		t.Fatalf("existing group changed: %v", err)
	}
	cfg.NVE.Members[10100] = device.NVEMember{McastGroup: "192.0.2.4"}
	if err := d.ValidateTarget(cfg); !errors.Is(err, plan.ErrPrerequisite) {
		t.Fatalf("non-multicast group accepted: %v", err)
	}
}
