package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
