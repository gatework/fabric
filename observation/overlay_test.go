package observation_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	wire "github.com/gatework/netparse/observation"
)

func overlayCapture(t *testing.T, files map[evidence.Dimension]string) capture.Capture {
	t.Helper()
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.10")}
	for i, p := range nxos.Probes() {
		file, ok := files[p.Dimension]
		if !ok {
			continue
		}
		if !observation.IsOverlayCommand(p.Command) {
			t.Fatalf("missing probe %s", p.Dimension)
		}
		o := capture.Output{Command: p.Command, RecordedAt: time.Unix(int64(i+10), 0)}
		if file != "" {
			data, err := os.ReadFile(filepath.Join("..", "vendors", "nxos", "testdata", file))
			if err != nil {
				t.Fatal(err)
			}
			o.Raw = string(data)
		}
		c.Outputs = append(c.Outputs, o)
	}
	return c
}

func TestOverlayPreservesOriginAndAllNextHops(t *testing.T) {
	t.Parallel()
	c := overlayCapture(t, map[evidence.Dimension]string{
		device.DimConfig: "leaf.cfg", device.DimNVEVNIs: "nve_vni.txt",
		device.DimMACs: "macs.txt", device.DimMACIPs: "macip_new.txt",
	})
	last := &c.Outputs[len(c.Outputs)-1]
	last.Raw = strings.Replace(last.Raw, "10.0.1.200 ", "10.0.1.200,10.0.1.201 ", 1)
	got, err := observation.ProjectOverlay(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if v := got.VTEP; v == nil || v.Primary.String() != "10.0.1.11" || v.Address.String() != "10.0.1.100" {
		t.Fatalf("VTEP %+v", v)
	}
	var hops []string
	var peer bool
	for _, b := range got.Bindings {
		if b.PeerLearned {
			peer = true
			if b.Local || b.Port != "" {
				t.Error("peer-learned MAC promoted to local attachment")
			}
		}
		if b.Dimension == device.DimMACIPs && b.Remote.IsValid() {
			if b.Local || b.VLAN != 100 || b.VNI != 10100 || b.VRF != "PROD" || !b.At.Equal(last.RecordedAt) || !b.VNIAt.Equal(c.Outputs[1].RecordedAt) || !b.VRFAt.Equal(c.Outputs[0].RecordedAt) {
				t.Errorf("binding %+v", b)
			}
			hops = append(hops, b.Remote.String())
		}
	}
	if !peer || !slices.Equal(hops, []string{"10.0.1.200", "10.0.1.201"}) {
		t.Fatalf("peer=%v hops=%v", peer, hops)
	}
}

func TestOverlayDistinguishesInapplicableAndMissing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		config string
		blank  bool
		absent bool
		status evidence.Status
	}{
		{"spine.cfg", false, true, evidence.StatusNotRequested},
		{"leaf.cfg", false, false, evidence.StatusNotRequested},
		{"leaf.cfg", true, false, evidence.StatusPartial},
	} {
		files := map[evidence.Dimension]string{device.DimConfig: tc.config}
		if tc.blank {
			files[device.DimNVEPeers] = ""
		}
		got, err := observation.ProjectOverlay(t.Context(), overlayCapture(t, files))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(got.Evidence, func(e observation.Evidence) bool {
			return e.Dimension == device.DimNVEPeers && e.Absent == tc.absent && e.Status == tc.status
		}) {
			t.Errorf("%+v: %+v", tc, got.Evidence)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := observation.ProjectOverlay(ctx, capture.Capture{}); !errors.Is(err, context.Canceled) || len(got.Evidence) != 0 {
		t.Fatalf("cancelled: %+v %v", got, err)
	}
}

func TestOverlayRequiresConsistentVPCMembership(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		file, replace, with string
		want                int
	}{
		{file: "vpc_ready.txt", want: 1},
		{file: "vpc.txt"},
		{file: "vpc_ready.txt", replace: "domain 10", with: "domain 11"},
		{file: "vpc_ready.txt", replace: "vpc 10", with: "vpc 11"},
		{file: "vpc_ready.txt", replace: "vpc 10", with: "vpc 10\ninterface port-channel20\n  vpc 20"},
		{file: "vpc_ready.txt", replace: " source 10.0.0.11", with: ""},
	} {
		c := overlayCapture(t, map[evidence.Dimension]string{device.DimConfig: "leaf.cfg", device.DimVPC: tc.file})
		if tc.replace != "" {
			c.Outputs[0].Raw = strings.Replace(c.Outputs[0].Raw, tc.replace, tc.with, 1)
		}
		got, err := observation.ProjectOverlay(t.Context(), c)
		if err != nil || got.VTEP == nil || !got.VTEP.PeerOK || len(got.VTEP.Members) != tc.want {
			t.Errorf("%+v: VTEP %+v, error %v", tc, got.VTEP, err)
		}
	}
}

func TestInvalidNVEClaimsDoNotBecomeOverlayFacts(t *testing.T) {
	t.Parallel()
	c := overlayCapture(t, map[evidence.Dimension]string{device.DimNVEPeers: ""})
	for _, rows := range []string{"nve1 192.0.2.20 UNKNOWN", "nve1 192.0.2.20 Up\nnve1 192.0.2.20 Down"} {
		c.Outputs[0].Raw = "Interface Peer-IP State\n" + rows
		p, err := observation.Project(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Snapshot.Peers) != 0 || !slices.ContainsFunc(p.Snapshot.Evidence, func(e wire.Evidence) bool {
			return e.Dimension == device.DimNVEPeers && e.Status == evidence.StatusPartial
		}) {
			t.Fatal("unconfirmed peer became overlay evidence")
		}
	}
}

func TestIdentityConflictCannotProduceOverlayFacts(t *testing.T) {
	t.Parallel()
	c := overlayCapture(t, map[evidence.Dimension]string{device.DimConfig: "leaf.cfg"})
	c.Outputs[0].Identity = evidence.IdentityMismatch
	got, err := observation.ProjectOverlay(t.Context(), c)
	if err != nil || got.VTEP != nil || !slices.ContainsFunc(got.Evidence, func(e observation.Evidence) bool {
		return e.Dimension == device.DimConfig && e.Status == evidence.StatusFailed
	}) {
		t.Fatalf("mismatched configuration reached projection: %+v %v", got, err)
	}
}
