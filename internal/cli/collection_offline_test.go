package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/capacity"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCapacityOfflineReplaysHistoricalEmptySummaries(t *testing.T) {
	t.Parallel()
	var out, diag, inventory bytes.Buffer
	e := testEnv(&out, &diag)
	e.home = t.TempDir()
	dir := filepath.Join(e.home, ".gatework", "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	e.environ = map[string]string{"GATEWORK_DATA_HOME": root}
	at := time.Now().UTC().Add(-time.Minute)
	batch := environment.NewCollection("fabric", at)
	batch.Finished = at
	inventory.WriteString("devices:\n")
	for i := 1; i <= 41; i++ {
		name := fmt.Sprintf("leaf%02d", i)
		d := nd.Device{ID: name, Name: name, Platform: nxos.Platform, Mgmt: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}
		fmt.Fprintf(&inventory, "  - {id: %s, name: %s, mgmt: %s, platform: cisco_nxos}\n", name, name, d.Mgmt)
		batch.Devices = append(batch.Devices, historicalEmptySummary(t, d, at))
	}
	if err := os.WriteFile(filepath.Join(dir, "devices.yml"), inventory.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: devices.yml\nconfig_ttl: 1h\nruntime_ttl: 1h\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := environment.Publish(t.Context(), bootstrap.VersionedDir(root), "lab", batch); err != nil {
		t.Fatal(err)
	}
	code := run(t.Context(), []string{"capacity", "--environment", "lab", "--offline", "--json", "--top", "41"}, e)
	var doc struct {
		Result    []capacity.Region
		Freshness []cache.Freshness
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != ExitOK || len(doc.Freshness) != 41 {
		t.Fatalf("capacity exit=%d freshness=%d err=%v %s", code, len(doc.Freshness), err, &diag)
	}
	total := 0
	for _, region := range doc.Result {
		for _, sw := range region.Switches {
			if sw.PortsIdle != 1 || sw.PortsUnknown != 0 {
				t.Fatalf("unexpected capacity %+v", sw)
			}
			total++
		}
	}
	if total != 41 {
		t.Fatalf("switches=%d", total)
	}
}

func historicalEmptySummary(t *testing.T, d nd.Device, at time.Time) environment.Member {
	t.Helper()
	c := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, "")}
	commands := ops.CommandSet{}
	for _, pair := range [][2]string{
		{nxos.RunningConfig, "hostname " + d.Name + "\ninterface Ethernet1/3\n  switchport\n"},
		{"show interface brief", "Ethernet VLAN Type Mode Status Reason Speed Port\nEth1/3          1       eth  access down    XCVR not inserted        auto(D) --\n"},
		{"show mac address-table", "VLAN MAC Address Type age Secure NTFY Ports\n"},
		{"show cdp neighbors detail", "Device ID:peer\nInterface: Ethernet1/10, Port ID (outgoing port): Ethernet1/20\n"},
		{"show port-channel summary", "show port-channel summary\r\n" + d.Name + "# "},
	} {
		commands["commands"] = append(commands["commands"], pair[0])
		c.Outputs = append(c.Outputs, capture.Output{Command: pair[0], Raw: pair[1], RecordedAt: at, CollectionID: d.Name, Identity: cache.IdentityMatched})
	}
	r := ops.Receipt(d, commands, []evidence.Dimension{"commands"}, c, cache.SourceCollected, nil)
	for _, cmd := range r.Dimensions[0].Commands {
		dim, _ := nxos.Dimension(cmd.Command)
		dr := cache.SummarizeCommands(dim, []cache.CommandReceipt{cmd})
		if dim == device.DimPortChannels {
			dr.Status = evidence.StatusPartial
		}
		r.Dimensions = append(r.Dimensions, dr)
	}
	m, _, err := environment.AttestCommands(r, c)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
