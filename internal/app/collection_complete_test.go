package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCollectionCompleteRequiresEvidenceOrAbsence(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "leaf1", Name: "leaf1", Mgmt: netip.MustParseAddr("192.0.2.10"), Platform: nxos.Platform}
	config := func(t *testing.T, raw string) environment.VerifiedMember {
		t.Helper()
		c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
			{Command: nxos.RunningConfig, Raw: raw, RecordedAt: time.Now().UTC(), Identity: cache.IdentityMatched, CollectionID: "config"},
		}}
		r := ops.Receipt(d, ops.CommandSet{"commands": {nxos.RunningConfig}}, []evidence.Dimension{"commands"}, c, cache.SourceCollected, nil)
		r.BatchStored = true
		m, p, err := environment.AttestCommands(r, c)
		if err != nil {
			t.Fatal(err)
		}
		return environment.VerifiedMember{Member: m, Proofs: p}
	}
	dims := []string{"configuration", "vpc", "nve_peers", "bgp_evpn", "ospf"}
	valid := config(t, "hostname leaf1\ninterface Ethernet1/1\n  switchport\n")
	if !verifiedResponses(t.Context(), valid) || verifiedResponses(t.Context(), config(t, "hostname leaf2\ninterface Ethernet1/1\n  switchport\n")) {
		t.Fatal("review ignored the pinned configuration identity")
	}
	if !CollectionComplete(t.Context(), valid, dims) {
		t.Fatal("conditional probes with verified absence should be covered")
	}
	for _, test := range []struct {
		name string
		dims []string
	}{
		{"all", nil}, {"all_marker", []string{"all"}}, {"required", []string{"cdp"}}, {"unsupported", []string{"unknown"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if CollectionComplete(t.Context(), valid, test.dims) {
				t.Fatal("missing table was accepted")
			}
		})
	}
	for _, test := range []struct{ name, raw string }{
		{"present", "hostname leaf1\nvpc domain 10\n"}, {"wrong_identity", "hostname leaf2\n"}, {"empty", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if CollectionComplete(t.Context(), config(t, test.raw), dims) {
				t.Fatal("invalid absence accepted")
			}
		})
	}
	for _, mutate := range []func(*cache.Receipt){
		func(r *cache.Receipt) { r.CloseFailure = failure.CodeClosed },
		func(r *cache.Receipt) { r.StorageFailure = failure.CodeStorage },
		func(r *cache.Receipt) { r.Source = cache.SourceFallback },
		func(r *cache.Receipt) { r.Dimensions[0].Status = evidence.StatusPartial },
		func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch },
	} {
		m := valid
		m.Receipt = valid.Receipt.Clone()
		mutate(&m.Receipt)
		if CollectionComplete(t.Context(), m, dims) {
			t.Fatal("degraded proof accepted")
		}
	}
	changed := config(t, "hostname leaf1\nvpc domain 10\n")
	changed.Capture.Outputs[0].Raw = valid.Capture.Outputs[0].Raw
	if CollectionComplete(t.Context(), changed, dims) {
		t.Fatal("modified config established absence")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if CollectionComplete(ctx, valid, dims) {
		t.Fatal("cancelled validation succeeded")
	}
}

func TestCollectionIdentityLocalSimulator(t *testing.T) {
	t.Parallel()
	cfg, err := nxos.ParseConfig(t.Context(), "hostname LAB\ninterface mgmt0\n  ip address 127.0.0.1/24\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, address string
		want          bool
	}{
		{"LAB", "127.0.0.1", true},
		{"OTHER", "127.0.0.1", false},
		{"LAB", "127.0.0.2", false},
		{"LAB", "0.0.0.0", false},
		{"LAB", "::", false},
	} {
		if cfg.MatchesCollectionIdentity(tc.name, netip.MustParseAddr(tc.address)) != tc.want {
			t.Errorf("name=%s addr=%s", tc.name, tc.address)
		}
	}
}

func TestCollectionQualityRejectsAlteredReceipt(t *testing.T) {
	t.Parallel()
	path := publish(t, t.TempDir(), "fixed", "Up", time.Now().UTC(), 1, true)
	ctx := testCaller(t, "actor", false)
	q := InsightRequest{Environment: "lab", Collection: "fixed"}
	if p, err := ReadInsight(ctx, path, "collection.quality", q); err != nil || p.Quality == nil || p.Quality.Total != 1 {
		t.Fatalf("missing initial receipt %v", err)
	}
	updateScanDB(t, path, `UPDATE private_members SET receipt_json=json_set(receipt_json,'$.failure','timeout')`)
	if p, err := ReadInsight(ctx, path, "collection.quality", q); err == nil && p.Quality != nil {
		t.Fatal("accepted a modified receipt")
	}
}
