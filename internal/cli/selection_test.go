package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/fabric/adapter/snapshot"
	"github.com/gatework/netops/cache"
	ndevice "github.com/gatework/netops/device"
)

func TestSavedSelectionResolvesReceiptsAndSkipsExcludedPeer(t *testing.T) {
	dir := snapshotDir(t)
	var b snapshot.Batch
	for i, addr := range []string{"198.51.100.11", "198.51.100.12"} {
		name, state := "inventory-first", "production"
		if i == 1 {
			name, state = "inventory-second", "maintenance"
		}
		d := ndevice.Device{Name: name, Mgmt: netip.MustParseAddr(addr), Vendor: "cisco", Platform: "cisco_nxos", Site: "dc1", Role: "leaf", Model: "N9K", Labels: map[string]string{"state": state}}
		b.Devices = append(b.Devices, snapshot.DeviceReceipt{Mgmt: addr, Receipt: cache.Receipt{Device: d, Stored: true}})
	}
	content, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "collection.json"), content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "198.51.100.12", "03-show-running-config.output"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	scope := []string{"--snapshot", dir, "--select", "site=dc1,role=leaf,model=N9K", "--exclude", "label:state=maintenance", "--json"}
	code, out, diag := runCLI(t, append([]string{"collection", "status"}, scope...)...)
	var doc struct {
		Result struct{ Devices []struct{ Name, Mgmt string } }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code == ExitError || len(doc.Result.Devices) != 1 || doc.Result.Devices[0].Name != "inventory-first" {
		t.Fatalf("status %d, %+v, %s, JSON %v", code, doc.Result.Devices, diag, err)
	}
	// The second archive is damaged and outside even a positive-only selection.
	scope = []string{"--snapshot", dir, "--select", "site=dc1,label:state=production", "--json"}
	code, out, diag = runCLI(t, append([]string{"diff", "--from", dir}, scope...)...)
	if code == ExitError || !json.Valid([]byte(out)) || strings.Contains(diag, "corrupt") || strings.Contains(out, "inventory-second") {
		t.Fatalf("selected before/after diff: %d, %.200s, %.240s", code, out, diag)
	}
	code, out, _ = runCLI(t, "collection", "status", "--snapshot", dir, "--select", "hostname=inventory-first", "--exclude", "hostname=DC1-LEF01", "--json")
	if code != ExitIncomplete || strings.Contains(out, "198.51.100.11") {
		t.Fatalf("captured alias was not excluded: %d, %s", code, out)
	}
}

func TestDirectCollectionNeverDialsExcludedPeer(t *testing.T) {
	addr := net.IPv4(127, 0, 0, 1)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	called := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			called <- struct{}{}
			c.Close()
		}
	}()
	var out, diag bytes.Buffer
	_, port, _ := net.SplitHostPort(l.Addr().String())
	e := env{stdout: &out, stderr: &diag, environ: map[string]string{"HOME": t.TempDir(), "NC_DEVICE_USERNAME": "fixture", "NC_DEVICE_PASSWORD": "fixture"}}
	code := run(t.Context(), []string{"collect", "--no-settings", "--select", "127.0.0.1", "--exclude", "vendor=cisco,127.0.0.1", "--collection-dir", t.TempDir(), "--port", port}, e)
	if code == ExitOK || !strings.Contains(diag.String(), "没有匹配的采集目标") {
		t.Fatalf("excluded direct selection: %d, %s", code, &diag)
	}
	select {
	case <-called:
		t.Fatal("excluded peer received a connection")
	default:
	}
}

func TestEnvironmentCheckScopesConnectionsBeforeCollection(t *testing.T) {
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
	cfg := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"lab.yml": fmt.Sprintf("inventory: devices.yml\nssh: {port: %d, login_timeout: 1s, connect_retries: 0}\n", listener.Addr().(*net.TCPAddr).Port),
		"devices.yml": `defaults: {platform: cisco_nxos}
devices:
  - {name: LEF01, mgmt: 127.0.0.1, site: north}
  - {name: LEF02, mgmt: 127.0.0.2, site: north}
  - {name: LEF01, mgmt: 127.0.0.3, site: south}
`,
	} {
		if err := os.WriteFile(filepath.Join(cfg, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	e.home, e.environ = home, map[string]string{"NC_DEVICE_USERNAME": "fixture", "NC_DEVICE_PASSWORD": "fixture"}
	args := []string{"check", "--environment", "lab", "--collect", "--collection-dir", t.TempDir(), "--region", "north", "--switch", "LEF01", "--json"}
	code := run(t.Context(), args, e)
	var doc struct {
		Freshness struct{ Collection snapshot.Batch }
	}
	if code != ExitIncomplete || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Freshness.Collection.Devices) != 1 ||
		doc.Freshness.Collection.Devices[0].Mgmt != "127.0.0.1" || connections.Load() != 1 {
		t.Fatalf("exit %d, connections %d, receipts %+v, stderr %s", code, connections.Load(), doc.Freshness.Collection.Devices, &diag)
	}
	// The report uses the name and region from intent even when the environment
	// lists the same address under another name and site.
	intent, err := os.ReadFile(testIntent)
	if err != nil {
		t.Fatal(err)
	}
	intentPath := filepath.Join(home, "intent.yml")
	content := strings.NewReplacer("198.51.100.11", "127.0.0.1", "198.51.100.12", "127.0.0.2").Replace(string(intent))
	if err := os.WriteFile(intentPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	code = run(t.Context(), []string{"check", "--environment", "lab", "--intent", intentPath, "--collect", "--collection-dir", t.TempDir(),
		"--region", "dc1", "--switch", "DC1-LEF01", "--json"}, e)
	if code != ExitIncomplete || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Freshness.Collection.Devices) != 1 ||
		doc.Freshness.Collection.Devices[0].Device.Name != "LEF01" || connections.Load() != 2 {
		t.Fatalf("intent naming: exit %d, connections %d, receipts %+v, stderr %s", code, connections.Load(), doc.Freshness.Collection.Devices, &diag)
	}
	diag.Reset()
	code = run(t.Context(), append(args, "--exclude", "hostname=LEF01"), e)
	if code != ExitError || !strings.Contains(diag.String(), "没有匹配") || connections.Load() != 2 {
		t.Fatalf("excluded selection: exit %d, connections %d, stderr %s", code, connections.Load(), &diag)
	}
}
