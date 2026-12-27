package operator_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/synth"
	"github.com/gatework/fabric/operator"
	"github.com/gatework/fabric/vendors/nxos"
)

func inspectionFixture(t *testing.T) (*op.Registry, string, string) {
	t.Helper()
	ctx := t.Context()
	home, artifacts, src := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("FABRIC_CONFIG", "")
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	conf := filepath.Join(home, "config", "environments")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f := synth.Generate(synth.Spec{Regions: 1, Spines: 2, Leaves: 6, Networks: 4, LocalHosts: 5, RemoteHosts: 20})
	r := f.Intent.Regions[0]
	var ds []device.Device
	for _, s := range r.Switches {
		d := device.Device{ID: s.Name, Name: s.Name, Platform: nxos.Platform, Mgmt: s.Mgmt.Addr, Site: r.Name, Labels: map[string]string{"internal": "inventory-only-marker"}}
		ds = append(ds, d)
		rc := cache.Receipt{Device: d}
		c := capture.Capture{Host: d.Mgmt, DeviceKey: rc.DeviceKey()}
		for _, p := range nxos.Probes() {
			if body, ok := f.Outputs[d.Mgmt][p.Command]; ok {
				c.Outputs = append(c.Outputs, capture.Output{Command: p.Command, Raw: body, RecordedAt: time.Unix(1700000000, 0)})
			}
		}
		if err := snapshot.WriteExport(ctx, filepath.Join(src, d.Mgmt.String()), "lab", d, c); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := yaml.Marshal(inventory.File{Devices: ds})
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(conf, "lab.yml"), []byte("inventory: devices.yml\n"))
	write(filepath.Join(conf, "devices.yml"), doc)
	doc, err = fabric.EncodeIntent(f.Intent)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(artifacts, "intent.yml"), doc)
	layout := bootstrap.Env{App: "fabric", Home: home, Environ: bootstrap.Environ(os.Environ())}
	inv, report := device.New(ds)
	if report.Accepted != len(ds) {
		t.Fatalf("inventory: %+v", report)
	}
	_, set, err := snapshot.ImportSet(ctx, filepath.Join(layout.EnvironmentDir("lab"), "cache"), "lab", inv, src, false)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := op.NewRegistry(operator.OperationsForEnvironment("lab", artifacts))
	if err != nil {
		t.Fatal(err)
	}
	return reg, set.ID, r.Name
}

func TestLinkedInspectionOfPinnedFabric(t *testing.T) {
	reg, id, region := inspectionFixture(t)
	for _, tc := range []struct {
		name    string
		version int
		params  map[string]any
	}{
		{"locate", 2, map[string]any{"target": "10.0.10.2", "vrf": "PROD", "region": region}},
		{"path", 2, map[string]any{"source": "10.0.10.2", "destination": "10.0.10.6", "src-vrf": "PROD", "dst-vrf": "PROD", "src-region": region, "dst-region": region}},
		{"capacity", 2, map[string]any{"region": region}},
		{"status", 1, map[string]any{"region": region}},
		{"check", 1, map[string]any{"region": region}},
	} {
		tc.params["snapshot"], tc.params["intent"] = id, "intent.yml"
		doc, err := reg.Call(t.Context(), "fabric."+tc.name, tc.params, nil)
		raw, encErr := json.Marshal(doc)
		var out struct {
			Version int `json:"result_version"`
			Status  string
			Result  json.RawMessage
		}
		if err != nil || encErr != nil || json.Unmarshal(raw, &out) != nil || out.Version != tc.version || out.Status != "ok" || len(out.Result) == 0 || string(out.Result) == "null" {
			t.Errorf("%s: %v %v %.420s", tc.name, err, encErr, raw)
		}
	}
}

func TestInspectionReferencesAndCapacityTop(t *testing.T) {
	reg, id, region := inspectionFixture(t)
	doc, err := reg.Call(t.Context(), "fabric.capacity", map[string]any{"snapshot": id, "intent": "intent.yml", "region": region, "top": 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := json.Marshal(doc["evidence"])
	if err != nil || bytes.Contains(e, []byte("inventory-only-marker")) || bytes.Contains(e, []byte("command")) || !bytes.Contains(e, []byte(id)) {
		t.Fatalf("unexpected evidence projection: %s (%v)", e, err)
	}
	raw, err := json.Marshal(doc["result"])
	var regions []struct {
		Switches []json.RawMessage
		Total    int `json:"switches_total"`
		Omitted  int `json:"switches_omitted"`
	}
	if err != nil || json.Unmarshal(raw, &regions) != nil || len(regions) != 1 || len(regions[0].Switches) != 1 || regions[0].Total != 8 || regions[0].Omitted != 7 {
		t.Fatalf("top result: %s (%v)", raw, err)
	}
}
