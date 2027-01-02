package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestAssignExplicitPlacement(t *testing.T) {
	t.Parallel()
	path, snap := assignmentFixture(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	in, err := fabric.DecodeIntent(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := in.Regions[0]
	r.Networks = append(r.Networks, &fabric.Network{Placement: fabric.PlaceSelected, VLAN: 250, Name: "batch", Switches: []string{"DC1-BDR01"}})
	original, err := fabric.EncodeIntent(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"assign", "--member", "DC1-LEF01:Eth1/8,DC1-LEF02:Eth1/8", "--vlans", "250", "--intent", path, "<capture>", snap, "--json", "--save", "--revision", intentRevision(t, path), "--idempotency-key", "extension", "-o", t.TempDir()}
	var out, diag bytes.Buffer
	if code := runFixture(t, append(args, "--confirm", intentRevision(t, path)), testEnv(&out, &diag)); code != ExitIncomplete {
		t.Fatalf("implicit extension %d %s %s", code, &out, &diag)
	}
	if current, err := os.ReadFile(path); err != nil || !bytes.Equal(current, original) {
		t.Fatal("rejected batch modified intent")
	}
	result := runResourceSave(t, append(args, "--extend-networks")...)
	var doc struct{ Result assignmentReport }
	if err := json.Unmarshal([]byte(result), &doc); err != nil {
		t.Fatal(err)
	}
	bundle, err := review.ReadBundle(t.Context(), doc.Result.PlanPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Items) != 2 || len(bundle.Extensions) != 2 || len(bundle.Waves) != 2 || bundle.ID != doc.Result.PlanID {
		t.Fatalf("unexpected saved plan %+v", doc.Result)
	}
	for _, it := range bundle.Items {
		if len(it.AccessTargets) != 1 || !strings.Contains(it.Review, "vn-segment 10250") || strings.Contains(it.Review, "vn-segment 10300") {
			t.Fatalf("wrong scope %s", it.Review)
		}
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := fabric.DecodeIntent(updated)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := persisted.Regions[0].Network(250)
	if !slices.Equal(n.Switches, []string{"DC1-BDR01", "DC1-LEF01", "DC1-LEF02"}) {
		t.Fatalf("placement %v", n.Switches)
	}
}

func TestUnidentifiedShowJSON(t *testing.T) {
	t.Parallel()
	files := map[evidence.Dimension]string{
		device.DimConfig: "leaf.cfg", device.DimCDP: "cdp.txt", device.DimLLDP: "lldp.txt",
		device.DimNVEPeers: "nve_peers.txt", device.DimNVEVNIs: "nve_vni.txt",
		device.DimBGP: "bgp.txt", device.DimOSPF: "ospf.txt", device.DimVPC: "vpc.txt",
		device.DimInterfaces: "interfaces.txt", device.DimPortChannels: "port_channels.txt",
		device.DimMACs: "macs.txt", device.DimL2Routes: "l2routes.txt", device.DimMACIPs: "macip_new.txt",
	}
	for _, p := range nxos.Probes() {
		t.Run(string(p.Dimension), func(t *testing.T) {
			t.Parallel()
			raw := runOK(t, "parse", "--json", "--file", "../../vendors/nxos/testdata/"+files[p.Dimension], "--show", p.Command)
			var res struct{ Result device.Switch }
			if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Result.Role != fabric.RoleUnset || !res.Result.Has(p.Dimension) {
				t.Fatalf("parse %s: %v %v", p.Command, err, res.Result.Coverage)
			}
		})
	}
}
