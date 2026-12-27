package cli

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
)

func TestEnvironmentCheckScopesConnectionsBeforeCollection(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var connections atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	home := t.TempDir()
	conf := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"lab.yml":     fmt.Sprintf("inventory: devices.yml\nssh: {port: %d, login_timeout: 1s, connect_retries: 0}\n", listener.Addr().(*net.TCPAddr).Port),
		"devices.yml": "defaults: {platform: cisco_nxos}\ndevices:\n  - {name: LEF01, mgmt: 127.0.0.1, site: north}\n  - {name: LEF02, mgmt: 127.0.0.2, site: north}\n  - {name: LEF01, mgmt: 127.0.0.3, site: south}\n",
	} {
		if err := os.WriteFile(filepath.Join(conf, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(testIntent)
	if err != nil {
		t.Fatal(err)
	}
	intent := filepath.Join(home, "intent.yaml")
	replacement := strings.NewReplacer("198.51.100.11", "127.0.0.1", "198.51.100.12", "127.0.0.2")
	if err := os.WriteFile(intent, []byte(replacement.Replace(string(raw))), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = home
	e.environ = map[string]string{"NC_DEVICE_USERNAME": "fixture", "NC_DEVICE_PASSWORD": "fixture"}
	for i, tc := range []struct{ intent, region, name string }{{"", "north", "LEF01"}, {intent, "dc1", "DC1-LEF01"}} {
		cmd := newCheck(e)
		cmd.SetContext(t.Context())
		for key, value := range map[string]string{"region": tc.region, "switch": tc.name} {
			if err := cmd.Flags().Set(key, value); err != nil {
				t.Fatal(err)
			}
		}
		if tc.intent != "" {
			if err := cmd.Flags().Set("select", "hostname=DC1-LEF01"); err != nil {
				t.Fatal(err)
			}
		}
		blocked := errors.New("selection changed")
		cmd.SetContext(collection.WithTargetGuard(t.Context(), func(selected []device.Device) error {
			if len(selected) != 1 || selected[0].Mgmt.String() != "127.0.0.1" {
				t.Fatal("guard did not receive the final inspection scope")
			}
			return blocked
		}))
		_, denied := environmentFleet(cmd, e, fleetFlags{intent: tc.intent}, ncli.ReadOptions{Environment: "lab", Live: true}, nil)
		if !errors.Is(denied, blocked) || connections.Load() != int32(i) {
			t.Fatalf("denied inspection %d: connections %d, err %v", i, connections.Load(), denied)
		}
		cmd.SetContext(t.Context())
		fleet, err := environmentFleet(cmd, e, fleetFlags{intent: tc.intent}, ncli.ReadOptions{Environment: "lab", Live: true}, nil)
		if err == nil || fleet == nil || len(fleet.Freshness) != 1 || fleet.Freshness[0].Device.Mgmt.String() != "127.0.0.1" || connections.Load() != int32(i+1) {
			t.Fatalf("query %d: selected %+v; connections %d; err %v", i, fleet, connections.Load(), err)
		}
		if err := cmd.Flags().Set("exclude", "hostname=LEF01"); err != nil {
			t.Fatal(err)
		}
		_, err = environmentFleet(cmd, e, fleetFlags{intent: tc.intent}, ncli.ReadOptions{Environment: "lab", Live: true}, nil)
		if err == nil || connections.Load() != int32(i+1) {
			t.Fatalf("excluded query connected: %v %d", err, connections.Load())
		}
	}
}
