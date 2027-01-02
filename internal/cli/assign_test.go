package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/deploy"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/netops/v2/store/snapshot"
)

func assignmentFixture(t *testing.T) (string, string) {
	t.Helper()
	return assignmentDiscoveryFixture(t, true)
}

func assignmentDiscoveryFixture(t *testing.T, discovery bool) (string, string) {
	t.Helper()
	intent := intentCopy(t)
	body, err := os.ReadFile(intent)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, []byte("\n  - name: mgmt\n    switches:\n      - {name: OOB01, mgmt: 192.0.2.8, role: oob}\n")...)
	if err = os.WriteFile(intent, body, 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	leaf, err := os.ReadFile("../../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		t.Fatal(err)
	}
	vpc, err := os.ReadFile("../../vendors/nxos/testdata/vpc_ready.txt")
	if err != nil {
		t.Fatal(err)
	}
	other := peerConfig(string(leaf))
	for addr, cfg := range map[string]string{"198.51.100.11": string(leaf), "198.51.100.12": other, "192.0.2.8": "hostname OOB01\nvlan 100\n"} {
		c := capture.Capture{Host: netip.MustParseAddr(addr)}
		status := "Ethernet VLAN Type Mode Status Reason Speed Port\n"
		if addr != "192.0.2.8" {
			// Physical ports already declared by the original leaf intent.
			status += "Eth1/3 1 eth access down Link not connected auto --\n" +
				"Eth1/20 1 eth access down Link not connected auto --\n"
		}
		for _, port := range []string{"Ethernet1/8", "Ethernet1/9", "Ethernet1/10", "Ethernet1/11"} {
			cfg += "\ninterface " + port + "\n  shutdown\n"
			status += port + " 1 eth access down Link not connected auto --\n"
		}
		for cmd, raw := range map[string]string{"show running-config": cfg, "show interface brief": status, "show cdp neighbors detail": "Device ID: mgmt\nInterface: mgmt0, Port ID (outgoing port): eth0\n",
			"show port-channel summary": "Group Port-channel Type Protocol Member Ports\n", "show vpc brief": string(vpc), "show mac address-table": "VLAN MAC Address Type age Secure NTFY Ports\n---------+-----------------+--------+---------+------+----+------------------\n"} {
			if !discovery && cmd == "show cdp neighbors detail" {
				continue
			}
			c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: raw, RecordedAt: time.Now().UTC()})
		}
		if err = snapshot.WriteDir(t.Context(), filepath.Join(root, addr), c); err != nil {
			t.Fatal(err)
		}
	}
	return intent, root
}

func TestServerWiringAcrossFormats(t *testing.T) {
	t.Parallel()
	in, snap := assignmentFixture(t)
	var out, diag bytes.Buffer
	e := testEnv(&out, &diag)
	id := ownedResourceSnapshot(t, &e, snap)
	plans := t.TempDir()
	before, _ := os.ReadFile(in)
	m := func(sw, nic string) provision.AccessMember {
		return provision.AccessMember{Switch: sw, Port: "auto", NIC: nic}
	}
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{
		{ID: "shared", Server: "node1", Plane: "业务=100;管理=101", Kind: "vpc", Mode: "trunk", VLANs: "100,101", Members: []provision.AccessMember{m("DC1-LEF01", "nic1"), m("DC1-LEF02", "nic2")}},
		{ID: "san", Server: "node1", Plane: "存储", Kind: "vpc", Mode: "access", VLANs: "200", Members: []provision.AccessMember{m("DC1-LEF01", "nic3"), m("DC1-LEF02", "nic4")}},
		{ID: "bmc", Server: "node1", Plane: "带外", Kind: "port", Mode: "access", VLANs: "100", Members: []provision.AccessMember{m("OOB01", "bmc")}},
	}}
	var first assignmentReport
	var reqFile string
	for _, format := range []string{"yaml", "xlsx"} {
		encode := encodeAssignmentYAML
		if format == "xlsx" {
			encode = encodeAssignmentBook
		}
		raw, err := encode(sheet)
		if err != nil {
			t.Fatal(err)
		}
		reqFile = filepath.Join(t.TempDir(), "server."+format)
		if err = os.WriteFile(reqFile, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		args := []string{"assign", "--file", reqFile, "--intent", in, "--snapshot", id, "--json", "-o", plans}
		if code := runFixture(t, args, e); code != ExitOK {
			t.Fatalf("preview %d %s %s", code, out.String(), diag.String())
		}
		var envelope struct {
			Result            assignmentReport
			Schema, Operation string
		}
		if err = json.Unmarshal(out.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		rep := envelope.Result
		if envelope.Schema != "gatework.operation.v2" || envelope.Operation != "fabric.assign" || len(rep.Wiring) != 3 || len(rep.Commands) != 3 || rep.PlanPath != "" || rep.Saved {
			t.Fatalf("unexpected preview %s", out.String())
		}
		if strings.Contains(rep.Commands["OOB01"], "router") || !strings.Contains(rep.Commands["OOB01"], "access vlan 100") {
			t.Fatalf("unexpected OOB script %s", rep.Commands["OOB01"])
		}
		if format == "yaml" {
			first = rep
		} else if !reflect.DeepEqual(first, rep) {
			t.Fatalf("YAML and Excel differed: %+v vs %+v", first, rep)
		}
	}
	if got, _ := os.ReadFile(in); !bytes.Equal(got, before) {
		t.Fatal("preview changed intent")
	}
	if _, err := os.Stat(in + ".bak"); !os.IsNotExist(err) {
		t.Fatal("preview created backup")
	}
	if entries, _ := os.ReadDir(plans); len(entries) != 0 {
		t.Fatal("preview wrote plan")
	}
	out.Reset()
	args := []string{"assign", "--file", reqFile, "--save", "--revision", intentRevision(t, in), "--confirm", first.PreviewDigest, "--idempotency-key", "assignment", "--intent", in, "--snapshot", id, "--json", "-o", plans}
	if code := runFixture(t, args, e); code != ExitOK {
		t.Fatalf("cross-format save %d %s %s", code, out.String(), diag.String())
	}
	var saved struct{ Result assignmentReport }
	if err := json.Unmarshal(out.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	b, err := review.ReadBundle(t.Context(), saved.Result.PlanPath)
	if err != nil || !saved.Result.Saved || b.ID != saved.Result.PlanID || len(b.Wiring) != 3 || len(b.Waves) < 2 {
		t.Fatalf("saved bundle %v: %v", b, err)
	}
	if old, _ := os.ReadFile(in + ".bak"); !bytes.Equal(old, before) {
		t.Fatal("missing original intent backup")
	}
}

func TestAssignRefusesWholeRequest(t *testing.T) {
	t.Parallel()
	intent, snap := assignmentFixture(t)
	root := t.TempDir()
	for _, tt := range []struct {
		args []string
		code int
	}{
		{[]string{"--member", "DC1-LEF01:Eth1/10,DC1-LEF02:Eth1/99", "--vlans", "100"}, ExitIncomplete},
		{[]string{"--switch", "OOB01", "--port", "Eth1/8", "--vlans", "209"}, ExitIncomplete},
		{[]string{"--file", "absent.xlsx", "--member", "DC1-LEF01:Eth1/10"}, ExitError},
	} {
		args := append([]string{"assign", "--save", "--revision", intentRevision(t, intent), "--confirm", intentRevision(t, intent), "--idempotency-key", "invalid-assignment", "--intent", intent, "<capture>", snap, "-o", root}, tt.args...)
		if code, out, msg := runCLI(t, args...); code != tt.code {
			t.Fatalf("%v: %d %s %s", tt.args, code, out, msg)
		}
	}
	if _, err := os.Stat(intent + ".bak"); !os.IsNotExist(err) {
		t.Fatal("refusal wrote intent")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatal("refusal published a partial plan")
	}
	out := runOK(t, "assign", "--switch", "OOB01", "--port", "Eth1/8", "--vlans", "100", "--intent", intent, "<capture>", snap)
	if !strings.Contains(out, "Ethernet1/8") {
		t.Fatal(out)
	}
}

// Both accepted Ethernet spellings identify the same physical link. Validate
// the other peer's bundle even after its own plan has fully converged.
func TestAssignmentReplanChecksBothPeers(t *testing.T) {
	t.Parallel()
	file, dir := assignmentFixture(t)
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	in, err := fabric.DecodeIntent(body)
	if err != nil {
		t.Fatal(err)
	}
	r := in.Regions[0]
	const first, second = "DC1-LEF01", "DC1-LEF02"
	a := &fabric.Attachment{
		Kind: fabric.AttachVPC, Switch: first, PortChannel: 78, Networks: []fabric.VLAN{100},
		Members: map[string][]string{first: {"Eth1/8"}, second: {"Ethernet1/8"}}, Access: &fabric.AccessPolicy{},
	}
	r.Attachments = append(r.Attachments, a)
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err := inventory.LoadSnapshot(t.Context(), dir, in, inventory.LoadOptions{Dimensions: inventory.AssignmentDimensions()})
	if err != nil {
		t.Fatal(err)
	}
	f.Owners = map[string]string{"198.51.100.11": "cli", "198.51.100.12": "cli"}
	req := review.PlanRequest{Fleet: f, Switches: []string{first}}
	if b, err := review.PlanContext(t.Context(), req); err == nil || b != nil {
		t.Fatalf("one-sided abbreviated vPC accepted: %v", err)
	}
	peer, err := f.Switch(second)
	if err != nil {
		t.Fatal(err)
	}
	sw, _ := r.Switch(second)
	for _, op := range plan.Diff(plan.Compile(r, sw), peer.Config, plan.Options{}) {
		if err := op.Apply(peer.Config); err != nil {
			t.Fatal(err)
		}
	}
	req.Switches = []string{first, second}
	if b, err := review.PlanContext(t.Context(), req); err == nil || b != nil {
		t.Fatalf("accepted a converged configuration without its new vPC member: %v", err)
	}
	peer.State.VPC.Members = append(peer.State.VPC.Members, device.VPCMember{ID: 20, Port: "Po20", Up: true, Consistent: true, VLANs: "100-101,300"}, device.VPCMember{ID: 78, Port: "Po78", Up: true, Consistent: true, VLANs: "100"})
	b, err := review.PlanContext(t.Context(), req)
	if err != nil || len(b.Items) != 1 || b.Unchanged != 1 || len(b.Refused) != 0 {
		t.Fatalf("one-sided repair with converged peer: %+v, %v", b, err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := review.WriteBundle(t.Context(), st, b); err != nil {
		t.Fatal(err)
	}
	saved, err := review.ReadBundle(t.Context(), st.Root())
	if err != nil || saved.Items[0].Peer == nil || saved.Items[0].Peer.Device.Mgmt != peer.Mgmt {
		t.Fatalf("lost unchanged peer baseline: %+v %v", saved, err)
	}
	drifted := peer.Config.Clone()
	drifted.Fingerprint = "changed-after-review"
	attempt, err := journal.StartAttempt(t.Context(), t.TempDir(), saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = attempt.Close() })
	rep := deploy.Deploy(t.Context(), deploy.Request{Bundle: saved, Attempt: attempt.ID, Journal: attempt, Gate: governance.GateOptions{AckRisk: true},
		Dial: func(mgmt netip.Addr) deploy.Switch {
			if mgmt != peer.Mgmt {
				t.Errorf("reached writing switch %v before guarding unchanged peer", mgmt)
			}
			return &unchangedPeer{cfg: drifted}
		}})
	if len(rep.Results) != 1 || rep.Results[0].Outcome != deploy.OutcomeDrifted || rep.Results[0].Checkpoint != "" {
		t.Fatalf("changed peer allowed deployment: %+v", rep)
	}
	peer.Config.Interfaces["Ethernet1/88"] = device.Interface{Kind: device.KindEthernet, ChannelGroup: 78, Layer2: true}
	if b, err := review.PlanContext(t.Context(), req); err == nil || b != nil {
		t.Fatalf("accepted foreign bundle member on unchanged peer: %v", err)
	}
}

type unchangedPeer struct {
	deploy.Switch
	cfg *device.Config
}

func (s *unchangedPeer) Read(context.Context) (*device.Config, error) { return s.cfg, nil }

func TestAssignSaveRecordsAlreadyConformingPort(t *testing.T) {
	t.Parallel()
	intent, dir := assignmentFixture(t)
	host := netip.MustParseAddr("192.0.2.8")
	c := capture.Capture{Host: host}
	for cmd, raw := range map[string]string{
		"show running-config":       "hostname OOB01\nvlan 100\ninterface Ethernet1/8\n  switchport\n  switchport mode access\n  switchport access vlan 100\n  no shutdown\n",
		"show interface brief":      "Ethernet VLAN Type Mode Status Reason Speed Port\nEth1/8 100 eth access up none 10G --\n",
		"show mac address-table":    "VLAN MAC Address Type age Secure NTFY Ports\n* 100 5254.00aa.0003 dynamic 0 F F Eth1/8\n",
		"show cdp neighbors detail": "Device ID: mgmt\nInterface: mgmt0, Port ID (outgoing port): eth0\n",
		"show port-channel summary": "Group Port-channel Type Protocol Member Ports\n",
	} {
		c.Outputs = append(c.Outputs, capture.Output{Command: cmd, Raw: raw, RecordedAt: time.Now().UTC()})
	}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(dir, host.String()), c); err != nil {
		t.Fatal(err)
	}
	out := runResourceSave(t, "assign", "--switch", "OOB01", "--port", "Eth1/8", "--vlans", "100", "--expect-mac", "5254.00aa.0003",
		"--server", "registered-bmc", "--intent", intent, "<capture>", dir, "--save", "--revision", intentRevision(t, intent), "--idempotency-key", "existing-port", "--output", t.TempDir())
	body, err := os.ReadFile(intent)
	if err != nil || !strings.Contains(string(body), "registered-bmc") || !strings.Contains(out, "无需下发") || strings.Contains(out, "预览完成") {
		t.Fatalf("conforming registration: %s, %v", out, err)
	}
}

func TestMissingDiscoveryAcrossCommands(t *testing.T) {
	t.Parallel()
	intent, snap := assignmentDiscoveryFixture(t, false)
	before := intentRevision(t, intent)
	for _, args := range [][]string{
		{"capacity"},
		{"port", "free", "--switch", "DC1-LEF01"},
		{"assign", "--server", "APP01", "--network", "web", "--dual"},
		{"assign", "--switch", "DC1-LEF01", "--port", "Eth1/8", "--vlans", "100", "--save", "--revision", before, "--confirm", before, "--idempotency-key", "no-discovery"},
	} {
		code, out, diag := runCLI(t, append(args, "--intent", intent, "<capture>", snap, "--json")...)
		var doc struct {
			Status string
			Result json.RawMessage
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code == 0 || code == ExitError || doc.Status == "ok" || strings.Contains(out, `"available":true`) || strings.Contains(out, `"saved":true`) {
			t.Errorf("%v exit %d %.220s %.160s", args, code, out, diag)
		}
		if args[0] == "port" && !strings.Contains(out, "neighbor_missing") {
			t.Errorf("missing reason %.180s", out)
		}
	}
	if intentRevision(t, intent) != before {
		t.Fatal("missing evidence changed intent")
	}
}
