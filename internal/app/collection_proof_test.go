package app

import (
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

func TestCommandFailureIsolation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		command  string
		code     failure.Code
		optional bool
	}{
		{"optional_timeout", nxos.RawCaptures()[1], failure.CodeTimeout, true},
		{"optional_rejected", nxos.RawCaptures()[0], failure.CodeRejected, true},
		{"runtime_closed", nxos.Probes()[2].Command, failure.CodeClosed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			at := time.Now().UTC()
			in := serviceCapture(t, at, "  vn-segment 10100\n", "10100", "Po100")
			c := in.Capture
			c.Outputs = append(c.Outputs, capture.Output{Command: tc.command, CollectionID: "last", Identity: cache.IdentityMatched, RecordedAt: at.Add(time.Second), Failure: tc.code})
			set := ops.CommandSet{}
			for _, o := range c.Outputs {
				set["commands"] = append(set["commands"], o.Command)
			}
			var err error
			if tc.code != failure.CodeRejected {
				err = failure.New(tc.code, "read")
			}
			r := ops.Receipt(in.Device, set, []evidence.Dimension{"commands"}, c, cache.SourceCollected, err)
			m, proofs, err := environment.AttestCommands(r, c)
			if err != nil {
				t.Fatal(err)
			}
			sw := rebuildSwitch(t.Context(), environment.VerifiedMember{Member: m, Proofs: proofs})
			for _, dim := range []evidence.Dimension{device.DimConfig, device.DimVPC} {
				if p, _ := commandProofForRead(&m, sw, proofs, dim, true); p.quality != "complete" {
					t.Fatalf("verified sibling %s lost %+v", dim, p)
				}
				if p, _ := commandProof(&m, sw, proofs, dim); p.quality == "complete" {
					t.Fatal("incomplete batch admitted for change")
				}
			}
			if !tc.optional {
				if p, _ := commandProofForRead(&m, sw, proofs, device.DimNVEPeers, true); p.quality == "complete" {
					t.Fatal("failed probe accepted")
				}
			}
			for _, mutate := range []func(*cache.Receipt){
				func(r *cache.Receipt) { r.StorageFailure = failure.CodeStorage },
				func(r *cache.Receipt) { r.CloseFailure = failure.CodeClosed },
				func(r *cache.Receipt) { r.Dimensions[0].Commands[1].Identity = cache.IdentityMismatch },
				func(r *cache.Receipt) { r.Dimensions[0].Commands[1].Source = cache.SourceFallback },
				func(r *cache.Receipt) { r.Dimensions[0].Commands[0].CollectionID = "different" },
				func(r *cache.Receipt) {
					d := cache.SummarizeCommands(device.DimConfig, []cache.CommandReceipt{proofs[0]})
					d.Status = evidence.StatusPartial
					r.Dimensions = append(r.Dimensions, d)
				},
			} {
				m.Receipt = r.Clone()
				mutate(&m.Receipt)
				if p, _ := commandProofForRead(&m, sw, proofs, device.DimConfig, true); p.quality == "complete" {
					t.Fatal("collection-wide conflict or decoder failure ignored")
				}
			}
		})
	}
}

func TestReplayedProjectionUsesCheckedCurrentDecoder(t *testing.T) {
	t.Parallel()
	const config = "hostname DC1-LEF01\ninterface Ethernet1/1\n  switchport\n"
	const vni = "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags\nnve1 10010 UnicastBGP Down CP L2 [UC]\n"
	for _, tc := range []struct {
		name        string
		dim         evidence.Dimension
		config, raw string
		complete    bool
	}{
		{"unconfigured_vni", device.DimNVEVNIs, config, vni, true},
		{"malformed_vni", device.DimNVEVNIs, config, vni + "bad row\n", false},
		{"empty_summary", device.DimPortChannels, config, "show port-channel summary\nDC1-LEF01#\n", true},
		{"present_channel", device.DimPortChannels, config + "interface port-channel10\n", " ", false},
		{"wrong_identity", device.DimPortChannels, "hostname wrong\ninterface Ethernet1/1\n", " ", false},
		{"malformed_summary", device.DimPortChannels, config, "Group unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := domainMember(t, 1, time.Now().UTC(), domainTable{device.DimConfig, tc.config})
			cmd, err := (nxos.Profile{}).Command(tc.dim)
			if err != nil {
				t.Fatal(err)
			}
			raw.Capture.Outputs = append(raw.Capture.Outputs, capture.Output{Command: cmd, Raw: tc.raw, Identity: cache.IdentityMatched, RecordedAt: time.Now().UTC(), CollectionID: "runtime"})
			set := ops.CommandSet{"commands": {raw.Capture.Outputs[0].Command, raw.Capture.Outputs[1].Command}}
			receipt := ops.Receipt(raw.Device, set, []evidence.Dimension{"commands"}, raw.Capture, cache.SourceCollected, nil)
			old := cache.SummarizeCommands(tc.dim, receipt.Dimensions[0].Commands[1:])
			old.Status = evidence.StatusPartial
			receipt.Dimensions = append(receipt.Dimensions, old)
			m, proofs, err := environment.AttestCommands(receipt, raw.Capture)
			if err != nil {
				t.Fatal(err)
			}
			sw := rebuildSwitch(t.Context(), environment.VerifiedMember{Member: m, Proofs: proofs})
			if p, _ := commandProofForRead(&m, sw, proofs, tc.dim, true); (p.quality == "complete") != tc.complete {
				t.Fatalf("decoder %s, proof %+v", sw.Coverage.Status(tc.dim), p)
			}
			if p, _ := commandProof(&m, sw, proofs, tc.dim); p.quality == "complete" || m.Receipt.Dimensions[1].Status != evidence.StatusPartial {
				t.Fatal("historical evidence changed or strict gate bypassed")
			}
			m.Receipt.Dimensions[1].Commands[0].Digest = evidence.DigestString("unrelated")
			if p, _ := commandProofForRead(&m, sw, proofs, tc.dim, true); p.quality == "complete" {
				t.Fatal("unrelated proof accepted")
			}
		})
	}
}
