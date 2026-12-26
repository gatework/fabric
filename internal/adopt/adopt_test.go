package adopt_test

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/adopt"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func sw(tb testing.TB, name, mgmt string, edit func(string) string) *device.Switch {
	tb.Helper()
	b, err := os.ReadFile("../../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		tb.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "DC1-LEF01", name)
	text = strings.Replace(text, "peer-keepalive destination 198.51.100.12 source 198.51.100.11",
		"peer-keepalive destination "+peerOf(mgmt)+" source "+mgmt, 1)
	return nxos.Assemble(tb.Context(), device.Identity{Mgmt: netip.MustParseAddr(mgmt)}, map[string]string{"show running-config": edit(text)})
}

func peerOf(mgmt string) string {
	if strings.HasSuffix(mgmt, ".11") {
		return "198.51.100.12"
	}
	return "198.51.100.11"
}

func keep(s string) string { return s }

func TestAdoptRoundTripPlansNothing(t *testing.T) {
	t.Parallel()
	switches := []*device.Switch{sw(t, "L1", "198.51.100.11", keep), sw(t, "L2", "198.51.100.12", keep)}
	rep := adopt.Region("dc1", switches)
	r := rep.Region
	if len(rep.Conflicts) != 0 {
		t.Fatalf("conflicts = %+v", rep.Conflicts)
	}
	l1, _ := r.Switch("L1")
	if peer, _ := r.Peer("L1"); l1.Role != fabric.RoleLeaf || peer != "L2" || r.VPCPairs[0].Domain != 10 || r.VPCPairs[0].AnycastVTEP.String() != "10.0.1.100" {
		t.Errorf("L1 = %+v", l1)
	}
	if r.Fabric.ASN != 65001 || r.Fabric.AnycastGatewayMAC != "0000.2222.3333" || r.Fabric.SVIMTU != 9216 || r.Fabric.SuppressARP {
		t.Errorf("fabric = %+v", r.Fabric)
	}
	if len(r.Tenants) != 1 || r.Tenants[0].VLAN != 999 || len(r.Networks) != 3 {
		t.Fatalf("tenants %+v networks %d", r.Tenants, len(r.Networks))
	}
	in := &fabric.Intent{Schema: fabric.IntentSchema, Regions: []*fabric.Region{r}}
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, s := range switches {
		desc, _ := r.Switch(s.Name)
		if ops := plan.Diff(plan.Compile(r, desc), s.Config, plan.Options{}); len(ops) != 0 {
			t.Errorf("%s: adopted intent plans %d operations", s.Name, len(ops))
		}
	}
}

func TestAdoptReportsDisagreement(t *testing.T) {
	t.Parallel()
	odd := func(s string) string {
		return strings.Replace(s, "ip address 10.10.101.1/24", "ip address 10.10.101.254/24", 1)
	}
	switches := []*device.Switch{
		sw(t, "L1", "198.51.100.11", keep), sw(t, "L2", "198.51.100.12", keep), sw(t, "L3", "198.51.100.13", odd),
	}
	rep := adopt.Region("dc1", switches)
	found := false
	for _, c := range rep.Conflicts {
		if strings.Contains(c.Subject, "networks[101]") && len(c.Outliers) == 1 && c.Outliers[0] == "L3" {
			found = true
		}
	}
	if !found {
		t.Fatalf("conflicts = %+v", rep.Conflicts)
	}
}

func TestInferRole(t *testing.T) {
	t.Parallel()
	b, _ := os.ReadFile("../../vendors/nxos/testdata/spine.cfg")
	cfg, err := nxos.ParseConfig(t.Context(), string(b))
	if err != nil {
		t.Fatal(err)
	}
	if r := adopt.InferRole(cfg); r != fabric.RoleSpine {
		t.Errorf("spine inferred as %s", r)
	}
}

func TestPluralityAndAmbiguousVPC(t *testing.T) {
	t.Parallel()
	var members []*device.Switch
	for i, asn := range []fabric.ASN{65001, 65001, 65002, 65003} {
		s := sw(t, fmt.Sprintf("L%d", i+1), fmt.Sprintf("198.51.100.%d", i+11), keep)
		s.Config.BGP.ASN = asn
		members = append(members, s)
	}
	members[2].Config.VPC.KeepaliveSource = members[1].Config.VPC.KeepaliveSource
	members[2].Config.VPC.KeepaliveDest = members[1].Config.VPC.KeepaliveDest
	rep := adopt.Region("dc1", members)
	if rep.Region.Fabric.ASN != 0 || len(rep.Region.VPCPairs) != 0 {
		t.Fatalf("unexpected adoption: ASN %v, vPC pairs %d", rep.Region.Fabric.ASN, len(rep.Region.VPCPairs))
	}
	for _, c := range rep.Conflicts {
		if c.Subject == "fabric.asn" && c.Chosen == "" && len(c.Outliers) == 4 {
			return
		}
	}
	t.Fatalf("missing ASN conflict: %+v", rep.Conflicts)
}
