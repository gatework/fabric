package app

import (
	"net/netip"
	"testing"
	"time"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
)

func TestPendingAndCompletedBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	layout := nboot.Env{App: "fabric", Environ: map[string]string{"GATEWORK_HOME": t.TempDir()}}
	d := device.Device{ID: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.10")}
	view := d
	view.Labels = map[string]string{"view": "other"}
	now := time.Now().UTC()
	check := func(d device.Device, want bool, times ...time.Time) {
		t.Helper()
		b, err := LoadBoundaries(ctx, layout, "lab")
		if err != nil {
			t.Fatal(err)
		}
		var c capture.Capture
		for _, at := range times {
			c.Outputs = append(c.Outputs, capture.Output{RecordedAt: at})
		}
		if err := b.Check(d, c); (err == nil) != want {
			t.Fatalf("want usable %t, got %v", want, err)
		}
	}
	record := func(id string, end time.Time, affected map[string]bool) {
		t.Helper()
		if err := RecordChange(ctx, layout, "lab", id, []device.Device{d}, end, affected); err != nil {
			t.Fatal(err)
		}
	}
	check(d, true, now)
	record("first", time.Time{}, nil)
	record("second", time.Time{}, nil)
	check(d, false, now)
	check(view, true, now)
	record("first", now, nil)
	check(d, false, now.Add(time.Second))
	record("second", now.Add(-time.Hour), nil)
	check(d, false, now.Add(time.Second), now)
	check(d, true, now.Add(time.Second))
	record("declined", time.Time{}, nil)
	record("declined", now.Add(time.Hour), map[string]bool{})
	check(d, true, now.Add(time.Second))
}
