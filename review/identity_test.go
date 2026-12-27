package review_test

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/change"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/review"
)

func TestIncrementBindsDeviceAndRepair(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		t.Fatal(err)
	}
	src := leaf(t, string(raw), 1)
	src.Region = ""
	if _, err := review.NewSource(src, 10100); !errors.Is(err, review.ErrSource) {
		t.Fatalf("missing region was eligible: %v", err)
	}
	src.Region = "west"
	source, err := review.NewSource(src, 10100)
	if err != nil {
		t.Fatal(err)
	}
	complete := strings.ReplaceAll(string(raw), src.Name, "LEAF-B")
	before := leaf(t, strings.Replace(complete, "  ip address 10.10.100.1/24\n", "", 1), 2)
	before.Region = src.Region
	request := review.Increment{Kind: review.AddGateway, Source: source, SourceID: "1", Target: before,
		Device: nd.Device{ID: "2", Name: before.Name, Mgmt: before.Mgmt, Platform: observation.Platform}, Created: time.Unix(1700000000, 0).UTC()}
	result, err := review.PlanIncrement(t.Context(), request)
	if err != nil || result.Status != review.Ready || !result.Plan.Matches("1", review.AddGateway, 10100, 100) {
		t.Fatalf("expected ready repair: %+v, %v", result, err)
	}
	doc, err := result.Plan.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := review.Decode(doc, evidence.DigestOf(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := review.CheckSource(t.Context(), decoded, "1", src); err != nil {
		t.Fatal(err)
	}
	if got := decoded.Segment(); got != (review.Segment{Region: "west", VNI: 10100, VLAN: 100, VRF: "PROD"}) {
		t.Fatalf("unexpected reviewed segment %+v", got)
	}
	if err := review.CheckSource(t.Context(), decoded, "2", src); !errors.Is(err, change.ErrDrifted) {
		t.Fatalf("source id changed: %v", err)
	}
	for _, changeSource := range []func(*device.Switch){
		func(sw *device.Switch) { sw.Region = "other" },
		func(sw *device.Switch) { sw.Config.Fingerprint = string(evidence.DigestString("other")) },
		func(sw *device.Switch) {
			svi := sw.Config.Interfaces["Vlan100"]
			svi.VRF = "other"
			sw.Config.Interfaces["Vlan100"] = svi
		},
		func(sw *device.Switch) { sw.Coverage = sw.Coverage.With(device.DimConfig, evidence.StatusPartial) },
	} {
		current := *src
		current.Config = src.Config.Clone()
		changeSource(&current)
		if err := review.CheckSource(t.Context(), decoded, "1", &current); err == nil {
			t.Fatal("accepted changed source")
		}
	}
	for key, replacement := range map[string]string{
		`"format":3`:               `"format":2`,
		`"kind":"svi_gateway_add"`: `"kind":"vlan_vni_add"`,
		`"vlan":"100"`:             `"vlan":"101"`,
		`"Mgmt":"198.51.100.11"`:   `"Mgmt":"198.51.100.12"`,
	} {
		altered := strings.Replace(string(doc), key, replacement, 1)
		if altered == string(doc) {
			t.Fatalf("missing test field %s", key)
		}
		if _, err := review.Decode([]byte(altered), evidence.DigestString(altered)); !errors.Is(err, change.ErrInvalid) {
			t.Errorf("accepted altered %s: %v", key, err)
		}
	}
	stale := before.Config.Clone()
	stale.Hostname = "OTHER"
	if err := review.Precheck(t.Context(), result.Plan, stale); !errors.Is(err, change.ErrDrifted) {
		t.Errorf("stale target hostname: %v", err)
	}
	foreign := before.Config.Clone()
	foreign.Interfaces["mgmt0"] = device.Interface{Kind: device.KindMgmt, Addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.111/24")}}
	if err := review.Precheck(t.Context(), result.Plan, foreign); !errors.Is(err, change.ErrDrifted) {
		t.Errorf("management mismatch: %v", err)
	}
	for _, alter := range []func(*review.Increment){
		func(r *review.Increment) { r.Device.ID = r.SourceID },
		func(r *review.Increment) { r.Device.Name = "OTHER" },
		func(r *review.Increment) { r.Device.Mgmt = src.Mgmt },
		func(r *review.Increment) { r.Target.Region = "other-site" },
		func(r *review.Increment) { r.Target.Name = "OTHER" },
	} {
		req := request
		copyTarget := *request.Target
		req.Target = &copyTarget
		alter(&req)
		if got, err := review.PlanIncrement(t.Context(), req); err != nil || got.Status != review.Blocked || got.Plan != nil {
			t.Fatalf("foreign target accepted: %+v, %v", got, err)
		}
	}
	src.Name = "foreign"
	if _, err := review.NewSource(src, 10100); !errors.Is(err, review.ErrSource) {
		t.Errorf("foreign source accepted: %v", err)
	}
}

func TestSourceRejectsIncompleteOverlay(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../vendors/nxos/testdata/leaf.cfg")
	if err != nil {
		t.Fatal(err)
	}
	for description, alter := range map[string]func(*device.Config){
		"missing EVPN instance": func(cfg *device.Config) { delete(cfg.EVPN, 10100) },
		"missing NVE member":    func(cfg *device.Config) { delete(cfg.NVE.Members, 10100) },
		"disabled NVE":          func(cfg *device.Config) { cfg.NVE.Shutdown = true },
		"disabled gateway": func(cfg *device.Config) {
			i := cfg.Interfaces["Vlan100"]
			i.Admin = device.AdminDown
			cfg.Interfaces[i.Name] = i
		},
	} {
		t.Run(description, func(t *testing.T) {
			t.Parallel()
			sw := leaf(t, string(raw), 1)
			alter(sw.Config)
			if _, err := review.NewSource(sw, 10100); !errors.Is(err, review.ErrSource) {
				t.Fatalf("accepted incomplete source, got %v", err)
			}
		})
	}
}
