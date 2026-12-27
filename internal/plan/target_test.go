package plan_test

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

func TestRetirementRequiresObservedAndPreviousOwnership(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(*device.Config, *plan.Desired, *plan.Desired)
	}{
		{"different mapping", func(c *device.Config, _, _ *plan.Desired) { c.VLANs[150] = device.VLAN{VNI: 10500} }},
		{"other VLAN", func(c *device.Config, _, _ *plan.Desired) { c.VLANs[250] = c.VLANs[150] }},
		{"routed VNI", func(c *device.Config, _, _ *plan.Desired) { c.VRFs["DMZ"] = device.VRF{VNI: 10150} }},
		{"orphan overlay", func(c *device.Config, _, _ *plan.Desired) { delete(c.VLANs, 150) }},
		{"active port", func(c *device.Config, _, _ *plan.Desired) {
			c.Interfaces["Ethernet1/2"] = device.Interface{NativeVLAN: 150}
		}},
		{"retained VNI", func(_ *device.Config, _, d *plan.Desired) { d.VLANs[500] = device.VLAN{VNI: 10150} }},
		{"unknown gateway", func(c *device.Config, _, _ *plan.Desired) {
			c.Interfaces["Vlan150"] = device.Interface{Kind: device.KindSVI, Name: "Vlan150", VRF: "DMZ"}
		}},
		{"no prior ownership", func(_ *device.Config, old, _ *plan.Desired) { delete(old.VLANs, 150) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, before, after := base(), desired(), desired()
			before.VLANs[150] = cfg.VLANs[150]
			after.Remove.Networks[150] = 10150
			tt.change(cfg, before, after)
			opt := plan.Options{Prune: true}
			if ops, err := plan.Delta(before, after, cfg, opt); !errors.Is(err, plan.ErrUnsafe) || len(ops) != 0 {
				t.Fatalf("retirement produced %s, error %v", refs(ops), err)
			}
			if after.ValidateTarget(cfg) != nil {
				for _, op := range plan.Diff(after, cfg, opt) {
					if op.Action() == plan.ActionDelete {
						t.Errorf("unsafe deletion in preview: %s", op.Ref())
					}
				}
			}
		})
	}
}

func TestRetirementIdempotentWithPrune(t *testing.T) {
	t.Parallel()
	cfg, before, after := base(), desired(), desired()
	before.VLANs[150] = cfg.VLANs[150]
	after.Remove.Networks[150] = 10150
	opt := plan.Options{Prune: true}
	ops, err := plan.Delta(before, after, cfg, opt)
	if err != nil || refs(ops) != "delete nve_member:10150, delete evpn:10150, delete vlan:150" {
		t.Fatalf("ops %s, error %v", refs(ops), err)
	}
	sim, err := plan.Simulate(cfg, ops)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := plan.Delta(before, after, sim, opt); err != nil || len(again) != 0 {
		t.Fatalf("retired segment: ops %s, error %v", refs(again), err)
	}
}

func TestPrunePreservesIncompleteSegmentsAndProtectedVRFs(t *testing.T) {
	t.Parallel()
	cfg := base()
	delete(cfg.EVPN, 10150)
	cfg.Interfaces["Vlan999"] = device.Interface{Kind: device.KindSVI, Name: "Vlan999", IPForward: true, VRF: "PROD"}
	cfg.BGP.VRFs["PROD"] = device.BGPVRF{Redistribute: map[string]string{"direct": "EXPORT"}}
	cfg.EVPN[10999] = device.EVPNVNI{RD: "auto"}
	cfg.NVE.Members[10998] = device.NVEMember{IngressBGP: true}
	if ops := plan.Diff(plan.NewDesired(), cfg, plan.Options{Prune: true}); len(ops) != 0 {
		t.Fatalf("unsafe prune %s", refs(ops))
	}
}

func TestHazardsExposeAmbiguousAndOrphanVNIs(t *testing.T) {
	t.Parallel()
	cfg := base()
	cfg.VRFs["DMZ"] = device.VRF{VNI: 50000}
	cfg.EVPN[50000] = device.EVPNVNI{}
	cfg.NVE.Members[60000] = device.NVEMember{AssociateVRF: true}
	cfg.EVPN[70000] = device.EVPNVNI{}
	got := strings.Join(plan.Hazards(cfg), " ")
	for _, want := range []string{"mapped by vrfs [DMZ PROD]", "both L2 and L3", "60000 has no unique vrf", "70000 has no vlan"} {
		if !strings.Contains(got, want) {
			t.Errorf("hazards missing %q in %q", want, got)
		}
	}
}

func TestSVIUpdatesPreserveSecondaryAddresses(t *testing.T) {
	t.Parallel()
	cfg, d := base(), desired()
	i := cfg.Interfaces["Vlan100"]
	i.Secondary = []netip.Prefix{netip.MustParsePrefix("10.1.100.1/24")}
	cfg.Interfaces[i.Name] = i
	want := d.SVIs[100]
	want.MTU = 9216
	d.SVIs[100] = want
	ops := plan.Diff(d, cfg, plan.Options{})
	sim, err := plan.Simulate(cfg, ops)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Untouched(cfg, sim, ops); err != nil {
		t.Fatal(err)
	}
	changed := sim.Interfaces[i.Name]
	changed.Secondary[0] = netip.MustParsePrefix("10.1.101.1/24")
	if err := plan.Untouched(cfg, sim, ops); !errors.Is(err, plan.ErrCollateral) {
		t.Fatalf("secondary lost: %v", err)
	}
	want.VRF = "DMZ"
	d.SVIs[100] = want
	if err := plan.Safe(cfg, plan.Diff(d, cfg, plan.Options{})); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("VRF move accepted: %v", err)
	}
}

func TestRetirementRefusesForeignNeighbor(t *testing.T) {
	t.Parallel()
	const peer = "192.0.2.1"
	cfg, before, after := base(), desired(), desired()
	cfg.BGP.Neighbors = map[string]device.BGPPeer{peer: {Inherit: "OTHER"}}
	before.BGPASN = fabric.ASN(65001)
	before.BGPNeighbors[peer] = device.BGPPeer{Inherit: "VTEPS"}
	after.Remove.Neighbors = []string{peer}
	if _, err := plan.Delta(before, after, cfg, plan.Options{}); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("foreign neighbor accepted: %v", err)
	}
}

func TestPruneConsidersRoutingDependenciesTogether(t *testing.T) {
	t.Parallel()
	cfg := base()
	delete(cfg.Interfaces, "Ethernet1/1")
	cfg.Interfaces["Vlan999"] = device.Interface{Kind: device.KindSVI, Name: "Vlan999", IPForward: true, VRF: "PROD"}
	d, opt := plan.NewDesired(), plan.Options{Prune: true}
	ops := plan.Diff(d, cfg, opt)
	if !strings.Contains(refs(ops), "delete vrf:PROD") || !strings.Contains(refs(ops), "delete svi:100") {
		t.Fatalf("complete unused tenant not pruned: %s", refs(ops))
	}
	if err := plan.Converges(d, cfg, ops, opt); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		reference func(*device.Config)
	}{
		{"static leak", func(c *device.Config) {
			c.VRFs["other"] = device.VRF{Routes: []device.StaticRoute{{NextHopVRF: "PROD"}}}
		}},
		{"service", func(c *device.Config) { c.Management.NTP.Servers[0].VRF = "PROD" }},
		{"peer keepalive", func(c *device.Config) { c.VPC = &device.VPCDomain{KeepaliveVRF: "PROD"} }},
		{"routed link", func(c *device.Config) { c.Interfaces["Ethernet1/4"] = device.Interface{VRF: "PROD"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := cfg.Clone()
			tt.reference(c)
			got := refs(plan.Diff(d, c, opt))
			if got != "delete nve_member:10150, delete evpn:10150, delete vlan:150" {
				t.Fatalf("protected tenant affected: %s", got)
			}
		})
	}
}

func TestResetRequiresOriginalAttachment(t *testing.T) {
	t.Parallel()
	const name = "Ethernet1/3"
	cfg := device.NewConfig()
	before, after := plan.NewDesired(), plan.NewDesired()
	before.Ports[name] = plan.PortIntent{Mode: fabric.PortAccess, VLANs: []fabric.VLAN{100}}
	after.Reset = []string{name}
	port := device.Interface{Name: name, Kind: device.KindEthernet, Layer2: true, Mode: fabric.PortAccess, AccessVLAN: 100}
	cfg.Interfaces[name] = port
	ops, err := plan.Delta(before, after, cfg, plan.Options{})
	if err != nil || len(ops) != 1 || ops[0].Ref().Kind != plan.KindInterfaceRst {
		t.Fatalf("owned reset: %v, %v", ops, err)
	}
	for _, mutate := range []func(*device.Interface){
		func(i *device.Interface) { i.AccessVLAN = 200 },
		func(i *device.Interface) { i.VPC = 12 },
		func(i *device.Interface) { i.ChannelGroup = 42 },
		func(i *device.Interface) { i.ACLIn = "protect" },
		func(i *device.Interface) { i.Description = "new server" },
		func(i *device.Interface) { i.Routed, i.Layer2 = true, false },
	} {
		changed := port
		mutate(&changed)
		cfg.Interfaces[name] = changed
		if got, err := plan.Delta(before, after, cfg, plan.Options{}); !errors.Is(err, plan.ErrUnsafe) || len(got) > 0 {
			t.Fatalf("reset a repurposed port %+v: %v, %v", changed, got, err)
		}
	}
	cfg.Interfaces[name] = port
	if _, err := plan.Delta(plan.NewDesired(), after, cfg, plan.Options{}); !errors.Is(err, plan.ErrUnsafe) {
		t.Fatalf("reset without previous ownership: %v", err)
	}
}

func TestRoutedUpdatePreservesUnmanagedInterfaceFields(t *testing.T) {
	t.Parallel()
	const name = "Ethernet1/3"
	cfg := device.NewConfig()
	address := netip.MustParsePrefix("10.0.0.1/30")
	cfg.Interfaces[name] = device.Interface{Name: name, Kind: device.KindEthernet, Routed: true, MTU: 1500, Description: "core", ACLOut: "egress", Addresses: []netip.Prefix{address}}
	have := plan.L3{Routed: true, MTU: 1500, Address: address}
	want := have
	want.MTU = 9216
	ops := []plan.Op{plan.InterfaceOp{Interface: name, Have: &have, Want: &want}}
	after, err := plan.Simulate(cfg, ops)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Untouched(cfg, after, ops); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*device.Interface){
		func(i *device.Interface) { i.ACLOut = "" },
		func(i *device.Interface) { i.Description = "" },
		func(i *device.Interface) { i.Addresses = append(i.Addresses, netip.MustParsePrefix("10.0.0.5/30")) },
	} {
		changed := after.Clone()
		i := changed.Interfaces[name]
		mutate(&i)
		changed.Interfaces[name] = i
		if err := plan.Untouched(cfg, changed, ops); !errors.Is(err, plan.ErrCollateral) {
			t.Fatalf("overlooked collateral on %s: %+v, %v", name, i, err)
		}
	}
}
