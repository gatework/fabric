package deploy_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/deploy"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
)

type oobSwitch struct {
	*fakeSwitch
	outputs  map[string]string
	loseLink bool
}

func (sw *oobSwitch) Run(_ context.Context, commands []string) (map[string]string, error) {
	out := map[string]string{}
	for _, cmd := range commands {
		s, ok := sw.outputs[cmd]
		if !ok {
			return nil, fmt.Errorf("unexpected command %q on a layer two switch", cmd)
		}
		if sw.loseLink && sw.changed && cmd == "show interface brief" {
			s = strings.Replace(s, "Eth1/9 100 eth access up", "Eth1/9 100 eth access down", 1)
		}
		out[cmd] = s
	}
	return out, nil
}

func TestAssignmentDeployChecksLivePorts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	addr := netip.MustParseAddr("192.0.2.8")
	in, err := fabric.DecodeIntent([]byte("schema: 2\nregions:\n  - name: racks\n    switches:\n      - {name: oob, mgmt: 192.0.2.8, role: oob}\n"))
	if err != nil {
		t.Fatal(err)
	}
	outs := map[string]string{
		"show port-channel summary": "Group Port-channel Type Protocol Member Ports\n",
		"show cdp neighbors detail": "Device ID: mgmt\nInterface: mgmt0, Port ID (outgoing port): eth0\n",
		"show running-config":       "hostname oob\nvlan 100\ninterface Ethernet1/8\n  shutdown\n",
		"show interface brief":      "Ethernet VLAN Type Mode Status Reason Speed Port\nEth1/8 1 eth access down Link not connected auto --\nEth1/9 100 eth access up none 10G --\n",
		"show mac address-table":    "VLAN MAC Address Type age Secure NTFY Ports\n---------+-----------------+--------+---------+------+----+------------------\n",
	}
	sw := nxos.Assemble(ctx, device.Identity{Name: "oob", Mgmt: addr, Region: "racks", Role: fabric.RoleOOB}, outs)
	f := &inventory.Fleet{Intent: in, Owners: map[string]string{addr.String(): "cli"}, Switches: []*device.Switch{sw}}
	sheet := provision.AssignmentSheet{Links: []provision.AccessLink{{ID: "bmc", Server: "srv", Kind: "port", Mode: "access", VLANs: "100", Members: []provision.AccessMember{{Switch: "oob", Port: "auto"}}}}}
	at := time.Now()
	out, err := review.PrepareAssignment(ctx, f, "", sheet, governance.Record{}, at)
	if err != nil {
		t.Fatal(err)
	}
	// Replanning the registered intent must carry the same physical-port
	// preconditions, including when the original assignment sheet is unavailable.
	f.Intent = out.Intent
	replanned, err := review.Plan(review.PlanRequest{Fleet: f, Now: at})
	if err != nil || len(replanned.Items) != 1 || len(replanned.Items[0].AccessTargets) != 1 {
		t.Fatalf("saved intent lost its live guard: %v %v", replanned, err)
	}
	newConnection := *sw
	newConnection.State = sw.State
	newConnection.State.MACs = []device.MACEntry{{MAC: fabric.MAC("5254.00aa.0003"), Port: "Ethernet1/8"}}
	changed, err := review.Plan(review.PlanRequest{Fleet: &inventory.Fleet{Intent: out.Intent, Switches: []*device.Switch{&newConnection}}, Now: at})
	if err == nil && (len(changed.Items) != 0 || len(changed.Refused) == 0) {
		t.Fatal("generic replan accepted newly occupied access port")
	}
	path := writeBundle(t, out.Bundle)
	b, err := review.ReadBundle(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"free", "new MAC", "new bundle membership", "new neighbor", "missing table", "missing discovery", "lost existing link"} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			s := &oobSwitch{fakeSwitch: &fakeSwitch{cfg: sw.Config.Clone(), ops: b.Items[0].Ops}, outputs: maps.Clone(outs), loseLink: state == "lost existing link"}
			if state == "new MAC" {
				s.outputs["show mac address-table"] += "* 100 5254.00aa.0003 dynamic 0 F F Eth1/8\n"
			}
			if state == "new bundle membership" {
				s.outputs["show port-channel summary"] += "44 Po44(SD) Eth LACP Eth1/8(I)\n"
			}
			if state == "new neighbor" {
				s.outputs["show cdp neighbors detail"] = "Device ID: other\nInterface: Eth1/8, Port ID (outgoing port): eth0\n"
			}
			if state == "missing discovery" {
				s.outputs["show cdp neighbors detail"] = ""
			}
			if state == "missing table" {
				s.outputs["show mac address-table"] = ""
			}
			rep := deploy.Deploy(t.Context(), deploy.Request{Bundle: b, Dial: func(netip.Addr) deploy.Switch { return s }, Journal: &memJournal{}, Now: func() time.Time { return at }})
			if state == "free" {
				if !rep.OK() || len(s.written) == 0 {
					t.Fatalf("expected verified writes: %+v", rep)
				}
			} else if state == "lost existing link" {
				if rep.OK() || len(rep.Results) != 1 || rep.Results[0].Outcome != deploy.OutcomeDegraded || !slices.Contains(rep.Results[0].Lost, "link Ethernet1/9 lost") {
					t.Fatalf("missing post-change OOB link loss: %+v", rep)
				}
			} else if rep.OK() || rep.StoppedAt == 0 || len(s.written) != 0 {
				t.Fatalf("expected zero configuration writes: %+v", rep)
			}
		})
	}
	data, err := os.ReadFile(filepath.Join(path, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(data), "\"port\": \"Ethernet1/8\"", "\"port\": \"Ethernet1/9\"", 1)
	if body == string(data) {
		t.Fatal("missing wiring in manifest")
	}
	if err = os.WriteFile(filepath.Join(path, "manifest.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = review.ReadBundle(ctx, path); !errors.Is(err, review.ErrTampered) {
		t.Fatalf("accepted altered cable in confirmed plan: %v", err)
	}
}
