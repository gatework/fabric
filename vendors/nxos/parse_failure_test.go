package nxos

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/fabric/device"
)

func TestParseFailure(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	for _, tc := range []struct {
		ctx   context.Context
		dim   evidence.Dimension
		input string
		want  failure.Code
	}{
		{ctx, device.DimPortChannels, "private", failure.CodeCancelled},
		{expired, device.DimConfig, "private", failure.CodeTimeout},
		{expired, device.DimInterfaces, "private", failure.CodeTimeout},
		{t.Context(), device.DimNVEPeers, strings.Repeat("\n", parse.DefaultMaxLines+1), failure.CodeLimit},
		{t.Context(), device.DimConfig, strings.Repeat("\n", configLimits.MaxLines+1), failure.CodeLimit},
	} {
		var sw device.Switch
		Observe(tc.ctx, &sw, tc.dim, tc.input)
		if got := sw.Issues[tc.dim]; sw.Coverage.Status(tc.dim) != evidence.StatusFailed || len(got) != 1 || got[0].Code != string(tc.want) {
			t.Errorf("%s: got %s, %v, want %s", tc.dim, sw.Coverage.Status(tc.dim), got, tc.want)
		}
	}
}
