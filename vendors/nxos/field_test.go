package nxos_test

import (
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestEmptyPortChannelNeedsPositiveConfigurationEvidence(t *testing.T) {
	t.Parallel()
	const base = "hostname leaf\ninterface Ethernet1/1\n  switchport\n"
	for _, tc := range []struct {
		config, text string
		complete     bool
	}{
		{base, " \n", true},
		{"", "", false},
		{"hostname leaf\n", "", false},
		{base + "  channel-group 20 mode active\n", "", false},
		{base + "interface port-channel20\n", "", false},
		{base + "vpc domain 2\n", "", false},
		{base, "% Invalid command", false},
		{base, "unexpected content", false},
	} {
		var sw device.Switch
		nxos.Observe(t.Context(), &sw, device.DimConfig, tc.config)
		if sw.Has(device.DimPortChannels) {
			t.Fatal("missing probe accepted")
		}
		nxos.Observe(t.Context(), &sw, device.DimPortChannels, tc.text)
		if sw.Has(device.DimPortChannels) != tc.complete {
			t.Errorf("%q + %q, expected complete=%t", tc.config, tc.text, tc.complete)
		}
	}
}

func TestUnconfiguredVLANHasNoBinding(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"Down", "Up"} {
		var sw device.Switch
		nxos.Observe(t.Context(), &sw, device.DimNVEVNIs, "Interface VNI State\nnve1 10100 UnicastBGP "+state+" CP L2 [UC]")
		rows := sw.State.NVEVNIs
		if state == "Down" {
			if !sw.Has(device.DimNVEVNIs) || len(rows) != 1 || rows[0].Up || !rows[0].Unconfigured || rows[0].Domain != "UC" {
				t.Fatalf("unconfigured VNI: %+v", rows)
			}
		} else if sw.Has(device.DimNVEVNIs) || len(rows) != 0 {
			t.Error("invalid Up [UC] accepted")
		}
	}
}
