package operator

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/netops/v2/operator/replay/replaytest"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

const vniBody = `Interface VNI Multicast-group State Mode Type [BD/VRF] Flags
nve1 10100 UnicastBGP Up CP L2 [100] SA
nve1 50000 n/a Down CP L3 [PRIVATE_VALUE]
`

func TestModelTables(t *testing.T) {
	fixture := func(name string) string {
		t.Helper()
		b, err := os.ReadFile("../vendors/nxos/testdata/" + name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, tc := range []struct {
		table     string
		dim       evidence.Dimension
		raw, want string
	}{
		{"config", "configuration", "hostname PRIVATE_VALUE\nvrf context PRIVATE_VALUE\ninterface Ethernet1/2\n  description PRIVATE_VALUE\n", `"interfaces":1`},
		{"interfaces", "interfaces", strings.ReplaceAll(fixture("interfaces"), "XCVR not inserted", "PRIVATE_VALUE"), `"up":false`},
		{"vpc", "vpc", strings.ReplaceAll(fixture("vpc_ready"), "primary", "PRIVATE_VALUE"), `"active_vlans":"100-101,999"`},
		{"ospf", "ospf", strings.ReplaceAll(fixture("ospf"), "default", "PRIVATE_VALUE"), `"full":false`},
		{"lldp", "lldp", strings.ReplaceAll(fixture("lldp"), "DC1-SPN01", "PRIVATE_VALUE"), `"remote_port":"Ethernet1/1"`},
		{"cdp", "cdp", strings.ReplaceAll(fixture("cdp"), "DC1-SPN01", "PRIVATE_VALUE"), `"remote_port":"Ethernet1/1"`},
		{"mac_ips", "mac_ips", fixture("macip_new"), `"ip":"10.10.100.22"`},
		{"l2routes", "l2routes", fixture("l2routes"), `"remote_vtep":"10.0.1.200"`},
		{"nve_vnis", "nve_vnis", vniBody, `"vlan":100`},
		{"nve_peers", "nve_peers", "Interface Peer-IP State\nnve1 192.0.2.20 Down\n", `"up":false`},
		{"bgp", "bgp_evpn", "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n192.0.2.20 4 65101 2 3 1 0 0 43w0d 0\n", `"prefixes":0`},
		{"port_channels", "port_channels", "Group Port- Type Protocol Member Ports\n101 Po101(SU) Eth LACP Eth1/1(P) Eth1/2(D)\n", `"bundled":1`},
		{"mac", "macs", "VLAN MAC Address Type age Secure NTFY Ports\nC 100 5254.00aa.0001 dynamic NA F F nve1(192.0.2.20)\n", `"remote_vtep":"192.0.2.20"`},
	} {
		t.Run(tc.table, func(t *testing.T) {
			req := modelRequest(t, tc.table, tc.dim, tc.raw)
			page, err := decodeModel(t.Context(), req)
			if err != nil || len(page.Gaps) != 0 || len(page.Rows) == 0 {
				t.Fatalf("page=%+v err=%v", page, err)
			}
			assertPublicRows(t, req, page, tc.want)
			replaytest.ModelTable(t, req, Operations(), OperationsForEnvironment(req.Ref.Environment, t.TempDir()), page, "PRIVATE_VALUE")
		})
	}
}

func defaultRequest(t *testing.T) replay.Request {
	t.Helper()
	return modelRequest(t, "nve_vnis", "nve_vnis", vniBody)
}

func TestModelDropsMalformedNextHop(t *testing.T) {
	t.Parallel()
	const raw = "Topology MAC Host IP Prod Flags Seq NextHop\n" +
		"100 5254.00aa.0001 192.0.2.8 BGP -- 0 192.0.2.44,bad-hop\n" +
		"100 5254.00aa.0002 192.0.2.9 HMM L 0 Local\n"
	req := modelRequest(t, "mac_ips", "mac_ips", raw)
	page, err := decodeModel(t.Context(), req)
	if err != nil || page.Total != 1 || len(page.Rows) != 1 || !slices.Contains(page.Gaps, "table_partial") || page.Rows[0].IP != "192.0.2.9" {
		t.Fatalf("expected only the verified MAC-IP row and a gap, got %+v %v", page, err)
	}
}

func TestModelInvalidPeers(t *testing.T) {
	t.Parallel()
	req := modelRequest(t, "nve_peers", "nve_peers", "Interface Peer-IP State\nnve1 192.0.2.1 UNKNOWN\nnve1 fe80::1%PRIVATE_VALUE Up\n")
	page, err := decodeModel(t.Context(), req)
	if err != nil || page.Total != 0 || len(page.Gaps) == 0 {
		t.Fatalf("untrusted peers: %+v %v", page, err)
	}
}

func modelRequest(t *testing.T, table string, dim evidence.Dimension, body string) replay.Request {
	t.Helper()
	cmd, err := (nxos.Profile{}).Command(dim)
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "leaf1", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: "cisco_nxos", Name: "PRIVATE_VALUE"}
	at := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	c := capture.Capture{Host: d.Mgmt, Prompt: "PRIVATE_VALUE#", Outputs: []capture.Output{
		{Command: nxos.RunningConfig, Raw: "PRIVATE_VALUE", RecordedAt: at},
		{Command: cmd, Raw: body, RecordedAt: at},
	}}
	plan := ops.CommandSet{"config": {nxos.RunningConfig}, dim: {cmd}}
	dims := []evidence.Dimension{"config", dim}
	if cmd == nxos.RunningConfig {
		c.Outputs = c.Outputs[1:]
		dims = dims[1:]
		delete(plan, "config")
	}
	rc := ops.Receipt(d, plan, dims, c, cache.SourceCollected, nil)
	rc.Stored = true
	m, err := environment.AttestedMember(rc, c)
	if err != nil {
		t.Fatal(err)
	}
	return replay.Request{Ref: environment.CollectionRef{Environment: "lab", Module: "fabric", ID: "fabric-audit-run"}, DeviceKey: rc.DeviceKey(), Member: m, Table: table, Limit: 25}
}

func assertPublicRows(t *testing.T, req replay.Request, page replay.Page[modelRow], want string) {
	t.Helper()
	index := 1
	if req.Table == "config" {
		index = 0
	}
	if !slices.Equal(page.Evidence, []string{environment.ObservationID(req.Ref.ID, req.DeviceKey, index)}) {
		t.Fatalf("wrong command evidence: %q", page.Evidence)
	}
	body, err := json.Marshal(page.Rows)
	if err != nil || !strings.Contains(string(body), want) || strings.Contains(string(body), "PRIVATE_VALUE") {
		t.Fatalf("unexpected projection %s: %v", body, err)
	}
}

func TestModelEvidenceFailures(t *testing.T) {
	t.Parallel()
	replaytest.EvidenceFailures(t, defaultRequest(t), "nve_vnis", decodeModel)
}

func TestModelPartialAndEmptyPage(t *testing.T) {
	t.Parallel()
	req := defaultRequest(t)
	req.Member.Receipt.Dimensions[1].Status = evidence.StatusPartial
	req.Limit = 1
	for _, offset := range []int{0, 1, 2, 2147483647} {
		req.Offset = offset
		page, err := decodeModel(t.Context(), req)
		if err != nil || !slices.Contains(page.Gaps, "table_partial") || page.Total != 2 || len(page.Rows) != min(1, max(0, 2-offset)) {
			t.Fatalf("offset %d: %+v %v", offset, page, err)
		}
	}
}

func TestModelPinnedRegistryCall(t *testing.T) {
	req := defaultRequest(t)
	replaytest.Publish(t, req)
	registry := func(items []op.Operation) *op.Registry {
		t.Helper()
		r, err := op.NewRegistry(items)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := registry(OperationsForEnvironment(req.Ref.Environment, t.TempDir()))
	// Fabric can filter the batch catalog by authorized device. Raw
	// member and model listings still require the environment grant.
	for _, rule := range []struct{ name, effect, scope string }{
		{"current", "read", "environment"}, {"collections", "read", "device_filter"},
		{"members", "read", "environment"}, {"model", "read", "environment"},
		{"refresh", "collect", "observation"},
	} {
		item, ok := r.Lookup("fabric." + rule.name)
		permission, scope := item.ManagedAccess()
		if !ok || permission != rule.effect || item.Effect != rule.effect || scope != rule.scope || len(item.Route) != 0 {
			t.Fatalf("%s: %v %s/%s/%s", rule.name, ok, permission, scope, item.Effect)
		}
	}
	if _, err := r.Call(t.Context(), "fabric.refresh", nil, nil); !errors.Is(err, op.ErrDenied) {
		t.Fatalf("read granted refresh: %v", err)
	}
	replaytest.Isolation(t, r, req)
	input := replaytest.Discover(t, r, req, "PRIVATE_VALUE")
	input["offset"], input["limit"] = 1, 1
	check := func(r *op.Registry) {
		t.Helper()
		doc, err := r.Call(t.Context(), "fabric.model", input, nil)
		body, encodeErr := json.Marshal(doc)
		if err != nil || encodeErr != nil || doc["status"] != "ok" || !strings.Contains(string(body), `"up":false`) || !strings.Contains(string(body), `"total":2`) || strings.Contains(string(body), "PRIVATE_VALUE") {
			t.Fatalf("invalid model response: %v %v", err, encodeErr)
		}
	}
	check(r)
	other := registry(OperationsForEnvironment("other", t.TempDir()))
	if doc, err := other.Call(t.Context(), "fabric.model", input, nil); err != nil || doc["status"] != "partial" {
		t.Fatalf("foreign environment: %v", err)
	}
	input["environment"] = req.Ref.Environment
	check(registry(Operations()))
}

func TestReviewedCatalog(t *testing.T) {
	t.Parallel()
	replaytest.Catalog(t, Operations(), OperationsForEnvironment("lab", t.TempDir()), 96)
}

func TestModelConditionalReceipt(t *testing.T) {
	t.Parallel()
	req := defaultRequest(t)
	group := req.Member.Receipt.Dimensions[1]
	group.Dimension = "commands"
	group.Commands = append(slices.Clone(req.Member.Receipt.Dimensions[0].Commands), group.Commands...)
	req.Member.Receipt.Dimensions = []cache.DimensionReceipt{group}
	page, err := decodeModel(t.Context(), req)
	if err != nil || page.Total != 2 || len(page.Gaps) != 0 {
		t.Fatalf("conditional receipt: %+v %v", page, err)
	}
	assertPublicRows(t, req, page, `"layer":"L3"`)
}

func TestReproject(t *testing.T) {
	req := defaultRequest(t)
	req.Member.Receipt.Dimensions[0].Dimension = "configuration"
	replaytest.Reproject(t, req, OperationsForEnvironment("lab", t.TempDir()), "PRIVATE_VALUE")
}

func TestReprojectRejectsPrivateHopAndUnknownPeer(t *testing.T) {
	for _, tc := range []struct {
		table          string
		dim            evidence.Dimension
		raw, want, gap string
	}{
		{"bindings", "l2routes", "Topology MAC Prod Flags Seq NextHop\n100 5254.00aa.0001 Local L 1 Eth1/2PRIVATE_VALUE\n100 5254.00aa.0002 Local L 1 Eth1/3\n", `"interface":"Eth1/3"`, "invalid_table_row"},
		{"peers", "nve_peers", "Interface Peer-IP State\nnve1 192.0.2.10 UNKNOWN\nnve1 192.0.2.20 Down\n", `"up":false`, "projection_incomplete"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			req := modelRequest(t, tc.table, tc.dim, tc.raw)
			req.Member.Receipt.Dimensions[0].Dimension = "configuration"
			// Display metadata cannot vouch for removing a real peer row.
			if tc.table == "peers" {
				req.Member.Capture.Outputs[1].Prompt = "nve1 192.0.2.20 Down"
			}
			replaytest.Publish(t, req)
			registry, err := op.NewRegistry(OperationsForEnvironment(req.Ref.Environment, t.TempDir()))
			if err != nil {
				t.Fatal(err)
			}
			args := map[string]any{"collection_id": req.Ref.ID, "device_key": req.DeviceKey, "table": tc.table}
			doc, err := registry.Call(t.Context(), "fabric.reproject", args, nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(doc)
			if err != nil || doc["status"] != "partial" || strings.Contains(string(body), "PRIVATE_VALUE") || !strings.Contains(string(body), tc.want) || !strings.Contains(string(body), tc.gap) || !strings.Contains(string(body), `"total":1`) {
				t.Fatal("untrusted row escaped or verified sibling was lost")
			}
		})
	}
}

func TestModelVerifiedEmptyPortChannels(t *testing.T) {
	t.Parallel()
	req := modelRequest(t, "port_channels", "port_channels", "\n")
	d := req.Member.Device
	d.Name = "leaf"
	c := req.Member.Capture
	c.Outputs[0].Raw = "hostname leaf\ninterface Ethernet1/1\n  switchport\n"
	for i := range c.Outputs {
		c.Outputs[i].Identity = cache.IdentityMatched
		c.Outputs[i].CollectionID = "same-session"
	}
	rc := ops.Receipt(d, ops.CommandSet{"commands": {nxos.RunningConfig, c.Outputs[1].Command}}, []evidence.Dimension{"commands"}, c, cache.SourceCollected, nil)
	req.DeviceKey = rc.DeviceKey()
	var err error
	req.Member, err = environment.AttestedMember(rc, c)
	if err != nil {
		t.Fatal(err)
	}
	page, err := decodeModel(t.Context(), req)
	if err != nil || len(page.Gaps) > 0 || page.Total != 0 || len(page.Evidence) != 2 {
		t.Fatalf("empty bundle proof: %+v %v", page, err)
	}
}
