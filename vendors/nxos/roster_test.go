package nxos_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

func rosterOutputs(tb testing.TB) map[string]string {
	tb.Helper()
	fixtures := map[evidence.Dimension]string{
		device.DimConfig: "leaf.cfg", device.DimNVEPeers: "nve_peers.txt",
		device.DimNVEVNIs: "nve_vni.txt", device.DimBGP: "bgp.txt",
		device.DimOSPF: "ospf.txt", device.DimVPC: "vpc.txt",
		device.DimInterfaces: "interfaces.txt", device.DimPortChannels: "port_channels.txt",
		device.DimMACs: "macs.txt", device.DimL2Routes: "l2routes.txt",
		device.DimMACIPs: "macip_new.txt", device.DimCDP: "cdp.txt", device.DimLLDP: "lldp.txt",
	}
	out := make(map[string]string, len(fixtures))
	for _, probe := range nxos.Probes() {
		out[probe.Command] = readFixture(tb, fixtures[probe.Dimension])
	}
	return out
}

func TestRosterDecoderOwnsEverySwitch(t *testing.T) {
	t.Parallel()
	out := rosterOutputs(t)
	var d nxos.RosterDecoder
	for i := range 5 {
		id := device.Identity{Region: "dc1"}
		want := nxos.Assemble(t.Context(), id, out)
		got := d.Assemble(t.Context(), id, out)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("switch %d differs from an independent replay", i)
		}
		got.Config.Hostname = ""
		s := &got.State
		s.NVEPeers[0].Peer = ""
		s.NVEVNIs[0].Domain = ""
		s.BGP.Neighbors[0].Address = ""
		s.OSPF[0].RouterID = ""
		s.VPC.DomainID = -1
		s.VPC.PeerLinks[0].ID = -1
		s.VPC.Members[0].ID = -1
		s.Interfaces[0].Name = ""
		s.PortChannels[0].Members[0].Port = ""
		s.MACs[0].MAC = ""
		s.L2Routes[0].NextHops[0] = ""
		s.MACIPs[0].NextHops[0] = ""
		s.Neighbors[0].DeviceID = ""
	}
}

func TestRosterDecoderPreservesGaps(t *testing.T) {
	t.Parallel()
	out := rosterOutputs(t)
	var d nxos.RosterDecoder
	check := func(ctx context.Context) {
		t.Helper()
		id := device.Identity{Region: "dc2", Name: "other"}
		want := nxos.Assemble(ctx, id, out)
		if got := d.Assemble(ctx, id, out); !reflect.DeepEqual(got, want) {
			t.Fatalf("coverage or content changed, issues %+v, want %+v", got.Issues, want.Issues)
		}
	}
	for range 3 {
		check(t.Context())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check(ctx)
	cmd, err := (nxos.Profile{}).Command(device.DimVPC)
	if err != nil {
		t.Fatal(err)
	}
	raw := out[cmd]
	for _, text := range []string{"", " ", "% Invalid command", "\xff", "partial", raw + "\ninvalid row", readFixture(t, "vpc_ready.txt"), strings.Repeat(" ", 33<<10) + raw} {
		out[cmd] = text
		for range 3 {
			check(t.Context())
		}
	}
	out[cmd] = ""
	out[nxos.RunningConfig] = readFixture(t, "spine.cfg")
	check(t.Context())
	delete(out, cmd)
	check(t.Context())
}

// A probe-by-probe replay retains the intermediate coverage map. Compare
// both bulk paths against it, especially when a blank table is complete
// only because a previous configuration proved the feature absent.
func TestRosterDecoderMatchesIndividualObservations(t *testing.T) {
	t.Parallel()
	id := device.Identity{Region: "test"}
	out := rosterOutputs(t)
	var d nxos.RosterDecoder
	var previous []*device.Switch
	var expected []*device.Switch
	for _, outputs := range []map[string]string{
		out, out, out,
		{},
		{nxos.RunningConfig: "hostname one\ninterface Ethernet1/1\n no shutdown", "show port-channel summary": "", "show vpc brief": ""},
		{nxos.RunningConfig: "hostname two\nvlan 0\n vn-segment -1", "show vpc brief": ""},
		{nxos.RunningConfig: "hostname three\ninterface Ethernet1/2\n description " + strings.Repeat("many words ", 30) +
			"\nip access-list big\n" + strings.Repeat(" permit ip any any\n", 80)},
		{nxos.RunningConfig: "hostname four\ninterface Ethernet1/3\n shutdown", "show ip ospf neighbors": "% Invalid command"},
		out,
	} {
		want := &device.Switch{Identity: id}
		for _, p := range nxos.Probes() {
			if text, ok := outputs[p.Command]; ok {
				nxos.Observe(t.Context(), want, p.Dimension, text)
				continue
			}
			status := evidence.StatusNotRequested
			if nxos.Absent(want.Config, p.Dimension) {
				status = evidence.StatusComplete
			}
			want.Coverage = want.Coverage.With(p.Dimension, status)
		}
		got := d.Assemble(t.Context(), id, outputs)
		plain := nxos.Assemble(t.Context(), id, outputs)
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(plain, want) {
			t.Fatalf("different state or coverage in case %d", len(previous))
		}
		previous = append(previous, got)
		expected = append(expected, want)
	}
	if !reflect.DeepEqual(previous, expected) {
		t.Fatal("a later observation mutated an earlier switch")
	}
}
