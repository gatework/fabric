package fleet

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
)

func interruptedFixture(code failure.Code) cache.Receipt {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d := device.Device{ID: "leaf", Name: "leaf", Mgmt: netip.MustParseAddr("192.0.2.11"), Platform: nxos.Platform}
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: nxos.RunningConfig, Raw: "hostname leaf\n", Identity: cache.IdentityMatched, CollectionID: "config", RecordedAt: at},
		{Command: nxos.RawCaptures()[1], Identity: cache.IdentityMatched, CollectionID: "extra", RecordedAt: at.Add(time.Minute), Failure: code},
	}}
	r := collectionResult(d, c, cache.SourceCollected, nil, failure.New(code, "read")).Receipt
	r.BatchStored = true
	return r
}

func TestCollectionRetryEligibility(t *testing.T) {
	t.Parallel()
	for _, code := range failure.Codes() {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()
			r := interruptedFixture(code)
			want := code == failure.CodeTimeout || code == failure.CodeClosed
			if got := CanRetryCollection(r); got != want {
				t.Fatalf("retryable %t, want %t", got, want)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*cache.Receipt)
	}{
		{"no_commit", func(r *cache.Receipt) { r.BatchStored = false }},
		{"no_storage", func(r *cache.Receipt) { r.StorageFailure = failure.CodeStorage }},
		{"no_close", func(r *cache.Receipt) { r.CloseFailure = failure.CodeClosed }},
		{"identity", func(r *cache.Receipt) { r.Dimensions[0].Commands[1].Identity = cache.IdentityMismatch }},
		{"unverified", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Identity = cache.IdentityUnavailable }},
		{"no_clock", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].ObservedAt = time.Time{} }},
		{"no_digest", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Digest = "" }},
		{"no_id", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].CollectionID = "" }},
		{"mixed_source", func(r *cache.Receipt) { r.Dimensions[0].Commands[1].Source = cache.SourceFallback }},
		{"unrelated_failure", func(r *cache.Receipt) { r.Failure = failure.CodeClosed }},
		{"duplicate", func(r *cache.Receipt) { r.Dimensions[0].Commands[1].Command = nxos.RunningConfig }},
		{"no_config", func(r *cache.Receipt) { r.Dimensions[0].Commands = r.Dimensions[0].Commands[1:] }},
		{"untrusted_command", func(r *cache.Receipt) { r.Dimensions[0].Commands[1].Command = "unregistered" }},
		{"earlier_rejection", func(r *cache.Receipt) {
			d := &r.Dimensions[0]
			mid := d.Commands[0]
			mid.Command, mid.Failure = nxos.RawCaptures()[0], failure.CodeRejected
			d.Commands = []cache.CommandReceipt{d.Commands[0], mid, d.Commands[1]}
		}},
		{"conflicting_projection", func(r *cache.Receipt) {
			r.Dimensions = append(r.Dimensions, cache.DimensionReceipt{Dimension: "vpc", Identity: cache.IdentityMismatch})
		}},
		{"changed_coverage", func(r *cache.Receipt) { r.Dimensions[0].Status = evidence.StatusComplete }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := interruptedFixture(failure.CodeTimeout)
			tc.mutate(&r)
			if CanRetryCollection(r) {
				t.Fatal("non-transient or unverified attempt accepted")
			}
		})
	}
}
