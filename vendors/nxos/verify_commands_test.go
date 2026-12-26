package nxos_test

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestVerifyRenderedConfiguration(t *testing.T) {
	t.Parallel()
	r := intentRegion(t)
	sw, _ := r.Switch("DC1-LEF01")
	// Include a physical NIC for each intent operation; its unrelated speed
	// setting belongs to the operator and must survive overlay or baseline edits.
	const original = "interface Eth1/3\ninterface Eth1/20\ninterface Eth1/49\ninterface Eth1/4\n  speed auto\ninterface Eth1/5\n  description old-server\n"
	cfg, err := nxos.ParseConfig(t.Context(), original)
	if err != nil {
		t.Fatal(err)
	}
	want := plan.Compile(r, sw)
	want.Settings[device.SettingTimezone] = "UTC 0 0"
	want.NTPServers["192.0.2.1"] = device.NTPServer{Address: "192.0.2.1"}
	want.LogServers["192.0.2.2"] = device.LogServer{Address: "192.0.2.2", Severity: 5}
	want.Reset = append(want.Reset, "Ethernet1/5")
	ops := plan.Diff(want, cfg, plan.Options{})
	seen := map[plan.Kind]bool{}
	for _, op := range ops {
		seen[op.Ref().Kind] = true
	}
	for _, kind := range []plan.Kind{plan.KindFeature, plan.KindSetting, plan.KindNTPServer, plan.KindLogServer,
		plan.KindVRF, plan.KindVLAN, plan.KindEVPN, plan.KindNVEMember, plan.KindSVI, plan.KindBGPVRF,
		plan.KindPort, plan.KindPortChannel, plan.KindInterface, plan.KindOSPF, plan.KindBGP, plan.KindBGPTemplate,
		plan.KindBGPNeighbor, plan.KindNVE, plan.KindVPCDomain, plan.KindInterfaceRst} {
		if !seen[kind] {
			t.Errorf("no %s operation in fixture", kind)
		}
	}
	if err := nxos.VerifyCommands(t.Context(), cfg, ops); err != nil {
		t.Fatal(err)
	}

	observed := parseLeaf(t)
	if err := nxos.VerifyCommands(t.Context(), observed, plan.Diff(plan.Compile(r, sw), observed, plan.Options{})); err != nil {
		t.Fatal(err)
	}
	if err := nxos.VerifyCommands(t.Context(), observed, plan.Diff(plan.NewDesired(), observed, plan.Options{Prune: true})); err != nil {
		t.Fatal(err)
	}
}

func TestReadbackUpdatesAndRemovals(t *testing.T) {
	t.Parallel()
	const original = `feature lacp
clock timezone UTC 0 0
ntp server 192.0.2.1
logging server 192.0.2.2
vlan 200
  name old
  vn-segment 10200
vrf context TENANT
  vni 50001
  rd auto
  address-family ipv4 unicast
    route-target both auto
    route-target both auto evpn
evpn
  vni 10200 l2
    rd auto
    route-target import auto
    route-target export auto
interface nve1
  member vni 10200
    ingress-replication protocol bgp
    suppress-arp
interface port-channel7
  switchport
  switchport mode access
interface Vlan200
  vrf member TENANT
  ip address 192.0.2.1/28
router ospf FABRIC
  router-id 192.0.2.3
router bgp 65001
  router-id 192.0.2.3
  neighbor 192.0.2.5
    remote-as 65002
    description customer
    address-family l2vpn evpn
      route-reflector-client
    address-family ipv4 unicast
  vrf TENANT
    address-family ipv4 unicast
      advertise l2vpn evpn
vpc domain 7
  peer-gateway
`
	cfg, err := nxos.ParseConfig(t.Context(), original)
	if err != nil {
		t.Fatal(err)
	}
	peer := cfg.BGP.Neighbors["192.0.2.5"]
	updatedPeer := device.BGPPeer{RemoteAS: 65002, Description: "customer", Families: []string{"ipv4 unicast"}}
	ops := []plan.Op{
		plan.FeatureOp{Name: "lacp"},
		plan.SettingOp{Setting: device.SettingTimezone, Have: "UTC 0 0"},
		plan.SettingOp{Setting: device.SettingVPCPeerGateway, Scope: "7", Have: device.Enabled},
		plan.NTPServerOp{Address: "192.0.2.1", Have: &cfg.Management.NTP.Servers[0]},
		plan.LogServerOp{Address: "192.0.2.2", Have: &cfg.Management.Logging.Servers[0]},
		plan.VLANOp{VLAN: 200, Have: new(cfg.VLANs[200]), Want: &device.VLAN{}},
		plan.VRFOp{Name: "TENANT", Have: new(cfg.VRFs["TENANT"]), Want: &device.VRF{RouteTargets: []string{"both auto evpn"}}},
		plan.EVPNOp{VNI: 10200, Have: new(cfg.EVPN[10200]), Want: &device.EVPNVNI{RouteTargets: []string{"export auto"}}},
		plan.NVEMemberOp{VNI: 10200, NVE: "nve1", Have: new(cfg.NVE.Members[10200]), Want: &device.NVEMember{IngressBGP: true}},
		plan.PortOp{Interface: "port-channel7", Have: &plan.Port{}},
		plan.SVIOp{VLAN: 200, Have: &plan.SVI{VRF: "TENANT", Address: netip.MustParsePrefix("192.0.2.1/28")}, Want: &plan.SVI{Address: netip.MustParsePrefix("192.0.2.1/28")}},
		plan.OSPFOp{Process: "FABRIC", Have: new(cfg.OSPF["FABRIC"]), Want: &device.OSPF{}},
		plan.BGPPeerOp{ASN: 65001, Key: "192.0.2.5", Have: &peer, Want: &updatedPeer},
		plan.BGPVRFOp{ASN: 65001, VRF: "TENANT", Have: new(cfg.BGP.VRFs["TENANT"])},
		plan.BGPOp{Have: &plan.BGPProcess{ASN: 65001, RouterID: "192.0.2.3"}, Want: &plan.BGPProcess{ASN: 65001}},
	}
	if err := nxos.VerifyCommands(t.Context(), cfg, ops); err != nil {
		t.Fatal(err)
	}
	before, err := nxos.ParseConfig(t.Context(), original)
	if err != nil || !reflect.DeepEqual(before, cfg) {
		t.Fatal("readback mutated observed configuration", err)
	}
	wrongScope := []plan.Op{plan.SettingOp{Setting: device.SettingBGPLogNeighbor, Scope: "65002", Want: device.Enabled}}
	if err := nxos.VerifyCommands(t.Context(), cfg, wrongScope); !errors.Is(err, plan.ErrCollateral) {
		t.Fatalf("wrong process context: %v", err)
	}
	// A scalar value with whitespace cannot be read back as an interface
	// name. Simulation alone accepts it, but the wire round trip must fail.
	bad := []plan.Op{plan.SettingOp{Setting: device.SettingNTPSource, Want: "loopback1 stray"}}
	if _, err := plan.Simulate(cfg, bad); err != nil {
		t.Fatal(err)
	}
	if err := nxos.VerifyCommands(t.Context(), cfg, bad); err == nil {
		t.Fatal("simulation alone accepted a non-reproducible value")
	}
}

func TestReadbackSingletonRemovalScope(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, block, child string
		remove             plan.Op
	}{
		{"bgp", "router bgp 65001", "  neighbor 192.0.2.3", plan.BGPOp{Have: &plan.BGPProcess{ASN: 65001}}},
		{"nve", "interface nve1", "  member vni 10100", plan.NVEOp{Have: &plan.NVEBase{Name: "nve1", Up: true}}},
		{"vpc", "vpc domain 1", "  peer-gateway", plan.VPCDomainOp{Have: &plan.VPCBase{ID: 1}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := nxos.ParseConfig(t.Context(), tc.block)
			if err != nil {
				t.Fatal(err)
			}
			if err := nxos.VerifyCommands(t.Context(), cfg, []plan.Op{tc.remove}); err != nil {
				t.Fatal(err)
			}
			cfg, err = nxos.ParseConfig(t.Context(), tc.block+"\n"+tc.child)
			if err != nil {
				t.Fatal(err)
			}
			if err := nxos.VerifyCommands(t.Context(), cfg, []plan.Op{tc.remove}); !errors.Is(err, plan.ErrCollateral) {
				t.Fatalf("unplanned child removed: %v", err)
			}
		})
	}
}
