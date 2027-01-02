package netconnector

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
)

type discoverySession struct {
	healthy  bool
	identity cache.IdentityStatus
	failure  failure.Code
	probes   []evidence.Dimension
}

func (s *discoverySession) Healthy() bool                  { return s.healthy }
func (s *discoverySession) Identity() cache.IdentityStatus { return s.identity }
func (s *discoverySession) Collect(_ context.Context, commands []string, _ *budget.Budget) (capture.Capture, error) {
	c := capture.Capture{Host: netip.MustParseAddr("192.0.2.1")}
	for _, cmd := range commands {
		d, _ := nxos.Dimension(cmd)
		s.probes = append(s.probes, d)
		o := capture.Output{Command: cmd, RecordedAt: time.Now().UTC()}
		if d == device.DimLLDP {
			o.Failure = s.failure
		}
		c.Outputs = append(c.Outputs, o)
	}
	return c, nil
}

func TestAutomaticDiscoveryFallback(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"enabled", "disabled", "rejected", "explicit", "unverified", "closed", "incomplete"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &discoverySession{healthy: name != "closed", identity: cache.IdentityMatched, failure: failure.CodeRejected}
			var dims []evidence.Dimension
			text := "hostname leaf\nfeature lldp\n"
			switch name {
			case "enabled":
				s.failure = ""
			case "disabled":
				text = "hostname leaf\n"
			case "explicit":
				dims = []evidence.Dimension{device.DimLLDP}
			case "unverified":
				s.identity = cache.IdentityUnavailable
			case "incomplete":
				s.failure = failure.CodeIncomplete
			}
			out, err := collectRuntime(t.Context(), s, nd.Device{Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: nxos.Platform}, text, dims)
			if slices.Contains(s.probes, device.DimLLDP) != (name != "disabled") || slices.Contains(s.probes, device.DimCDP) != (name == "rejected" || name == "disabled") {
				t.Fatalf("probes %v err %v", s.probes, err)
			}
			if name == "rejected" && (failure.Primary(err) != failure.CodeRejected || len(out.Outputs) != len(s.probes)) {
				t.Fatal("lost failure receipt")
			}
		})
	}
}
