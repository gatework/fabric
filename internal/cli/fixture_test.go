package cli

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"
)

func importCaptureFixture(t *testing.T, e *env, src string) string {
	t.Helper()
	return importNamedCaptureFixture(t, e, src, nil)
}

func importNamedCaptureFixture(t *testing.T, e *env, src string, names map[string]string) string {
	t.Helper()
	if e.home == "" {
		e.home = t.TempDir()
	}
	e.environ = maps.Clone(e.environ)
	if e.environ == nil {
		e.environ = map[string]string{}
	}
	e.environ["GATEWORK_ENVIRONMENT"] = "fixture"
	conf := filepath.Join(e.home, ".gatework", "environments")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	dirs, err := snapshot.List(src)
	if err != nil {
		t.Fatal(err)
	}
	var ds []device.Device
	for _, dir := range dirs {
		ds = append(ds, device.Device{Name: names[filepath.Base(dir)], Mgmt: netip.MustParseAddr(filepath.Base(dir)), Platform: "cisco_nxos"})
	}
	inv, _ := device.New(ds)
	if len(dirs) > 0 {
		export := t.TempDir()
		for _, d := range inv.All() {
			c, err := snapshot.ReadLegacyDir(t.Context(), filepath.Join(src, d.Mgmt.String()), nil)
			if err != nil {
				t.Fatal(err)
			}
			for i, o := range c.Outputs {
				if o.RecordedAt.IsZero() {
					c.Outputs[i].RecordedAt = time.Unix(1700000000, 0)
				}
			}
			if err := snapshot.WriteExport(t.Context(), filepath.Join(export, d.Mgmt.String()), "fixture", d, c); err != nil {
				t.Fatal(err)
			}
		}
		src = export
	}
	b, err := yaml.Marshal(inventory.File{Devices: inv.All()})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(conf, "fixture-devices.yml"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(conf, "fixture.yml"), []byte("inventory: fixture-devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, set, err := snapshot.ImportSet(t.Context(), filepath.Join((nboot.Env{Home: e.home, Environ: e.environ}).EnvironmentDir("fixture"), "cache"), "fixture", inv, src, false)
	if err != nil {
		t.Fatal(err)
	}
	return set.ID
}

func runFixture(t *testing.T, args []string, e env) int {
	t.Helper()
	args = slices.Clone(args)
	for i, arg := range args {
		switch arg {
		case "<capture>":
			args[i] = "--snapshot"
		case "<previous>":
			args[i] = "--from"
		default:
			continue
		}
		args[i+1] = importCaptureFixture(t, &e, args[i+1])
	}
	return run(t.Context(), args, e)
}
