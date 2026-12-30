package check_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/vendors/nxos"
)

func regionalFindings(t *testing.T, switches []*device.Switch, rule assess.RuleID) []assess.Finding {
	t.Helper()
	a, err := check.NewAssessor(assess.Policy{}, nxos.Profile{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := a.Fabric(t.Context(), &check.Fabric{Name: "r", Switches: switches})
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(rep.Findings, func(f assess.Finding) bool { return f.Rule != rule })
}

func TestMappingRequiresStrictMajority(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		vnis []fabric.VNI
		want string
	}{
		{[]fabric.VNI{10100, 20100}, ""},
		{[]fabric.VNI{10100, 20100, 10100, 30100}, ""},
		{[]fabric.VNI{10100, 20100, 10100}, "10100"},
	} {
		var switches []*device.Switch
		for i, vni := range tc.vnis {
			sw := &device.Switch{Name: []string{"leaf-a", "leaf-b", "leaf-c", "leaf-d"}[i], Role: fabric.RoleLeaf, Region: "r", Config: device.NewConfig()}
			sw.Config.VLANs[100] = device.VLAN{VNI: vni}
			sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete)
			switches = append(switches, sw)
		}
		fd := regionalFindings(t, switches, check.RuleVLANMapping)
		if len(fd) != 1 || fd[0].Expected != tc.want {
			t.Fatalf("%v findings %+v", tc.vnis, fd)
		}
		if tc.want == "" {
			for _, sw := range switches {
				if !strings.Contains(fd[0].Detail, sw.Name) || !strings.Contains(fd[0].Detail, sw.Config.VLANs[100].VNI.String()) {
					t.Errorf("%v incomplete groups in %q", tc.vnis, fd[0].Detail)
					break
				}
			}
		}
		slices.Reverse(switches)
		if reversed := regionalFindings(t, switches, check.RuleVLANMapping); len(reversed) != 1 || reversed[0].Detail != fd[0].Detail {
			t.Errorf("input order changed verdict: %+v", reversed)
		}
	}
}

func TestRegionalDuplicatesSeparateVRFs(t *testing.T) {
	t.Parallel()
	sw := &device.Switch{Name: "leaf", Role: fabric.RoleLeaf, Region: "r", Config: device.NewConfig()}
	sw.Config.Interfaces["Vlan10"] = device.Interface{VRF: "red"}
	sw.Config.Interfaces["Vlan20"] = device.Interface{VRF: "blue"}
	sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusComplete).With(device.DimMACIPs, evidence.StatusComplete)
	const ip = "192.0.2.1"
	sw.State.MACIPs = []device.MACIPRoute{
		{Topology: "10", IP: ip, MAC: "0200.0000.0001"}, {Topology: "10", IP: ip, MAC: "0200.0000.0002"},
		{Topology: "20", IP: ip, MAC: "0200.0000.0003"}, {Topology: "20", IP: ip, MAC: "0200.0000.0004"},
	}
	f := regionalFindings(t, []*device.Switch{sw}, check.RuleDuplicateIP)
	if len(f) != 2 || f[0].Subject.String() == f[1].Subject.String() || f[0].Actual != "2" || f[1].Actual != "2" {
		t.Fatalf("expected two domain-specific conflicts, got %+v", f)
	}
}
