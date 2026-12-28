package assure_test

import (
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/assure"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/vendors/nxos"
)

// Set FABRIC_SCALE_REPLAY=1 for the ten-region, 1,000-switch replay.
func TestSyntheticFleetRecovery(t *testing.T) {
	spec := synth.Spec{Regions: 2, Spines: 2, Leaves: 6, Networks: 4, LocalHosts: 5, RemoteHosts: 20}
	if os.Getenv("FABRIC_SCALE_REPLAY") == "1" {
		spec = synth.Thousand()
	}
	g := synth.Generate(spec)
	dir := t.TempDir()
	if err := g.Write(dir); err != nil {
		t.Fatal(err)
	}
	f, err := fleet.LoadSnapshot(t.Context(), dir, g.Intent, fleet.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := spec.Regions * (spec.Spines + spec.Leaves)
	if f.ReadFailed || len(f.Switches) != want {
		t.Fatalf("loaded %d of %d switches", len(f.Switches), want)
	}
	vteps := map[string]*device.Switch{}
	for _, sw := range f.Switches {
		if !sw.Configured() || len(sw.Issues) > 0 {
			t.Fatalf("incomplete evidence on %s %v", sw.Name, sw.Issues)
		}
		if len(sw.State.NVEPeers) > 0 && vteps[sw.Region] == nil {
			vteps[sw.Region] = sw
		}
	}
	if len(vteps) != spec.Regions {
		t.Fatal("missing VTEP in a simulated region")
	}
	assertFailures := func(expected map[string]string) {
		t.Helper()
		report, err := assure.Check(t.Context(), assure.CheckRequest{Fleet: f})
		if err != nil || len(report.Switches) != want || len(report.Fabrics) != spec.Regions {
			t.Fatalf("assessed %d switches in %d regions, error %v", len(report.Switches), len(report.Fabrics), err)
		}
		down := make(map[string]string)
		for key, result := range report.Switches {
			for _, finding := range result.Findings {
				if finding.Rule != check.RuleNVEPeerDown {
					continue
				}
				if down[key] != "" {
					t.Fatalf("duplicate peer failure on %s", key)
				}
				down[key] = finding.Subject.Key()
			}
		}
		if !maps.Equal(down, expected) {
			t.Fatalf("incorrect device and NVE peer attribution, got %v, want %v", down, expected)
		}
	}
	assertFailures(nil)
	expected := make(map[string]string, len(vteps))
	for _, sw := range vteps {
		body := g.Outputs[sw.Mgmt]["show nve peers"]
		expected[sw.Key()] = sw.State.NVEPeers[0].Peer
		nxos.Observe(t.Context(), sw, device.DimNVEPeers, strings.Replace(body, " Up ", " Down ", 1))
	}
	assertFailures(expected)
	for _, sw := range vteps {
		nxos.Observe(t.Context(), sw, device.DimNVEPeers, g.Outputs[sw.Mgmt]["show nve peers"])
		if !sw.Has(device.DimNVEPeers) || len(sw.State.NVEPeers) == 0 || sw.State.NVEPeers[0].Peer != expected[sw.Key()] || !sw.State.NVEPeers[0].Up {
			t.Fatalf("recovery lacks complete evidence for %s", sw.Key())
		}
	}
	assertFailures(nil)
	t.Logf("%d switches, %d regions, %d simulated peer failures recovered", want, spec.Regions, len(vteps))
}
