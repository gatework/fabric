package nxos_test

import (
	"strings"
	"testing"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/capture"
)

func TestPromptCannotRemovePeerEvidence(t *testing.T) {
	t.Parallel()
	const last = "nve1 192.0.2.20 Down"
	out := capture.Output{Command: "show nve peers", Raw: "show nve peers\r\nInterface Peer-IP State\r\n" + last + "\r\nleaf-1#\r\n"}
	digest := out.Digest()
	for _, prompt := range []string{"", "leaf-1#", last, " " + last + " ", last + "\x00"} {
		out.Prompt = prompt
		var sw device.Switch
		nxos.Observe(t.Context(), &sw, device.DimNVEPeers, nxos.Text(t.Context(), out))
		if out.Digest() != digest || !sw.Has(device.DimNVEPeers) || len(sw.State.NVEPeers) != 1 || sw.State.NVEPeers[0].State != "Down" {
			t.Fatalf("identical evidence yielded different peers with prompt %q", prompt)
		}
	}
}

func TestCleanRecognizesRecordedNXOSPrompt(t *testing.T) {
	t.Parallel()
	for _, prompt := range []string{"leaf-1(config-if)#", "leaf:2>", "leaf-1# ", strings.Repeat("a", 80) + "#"} {
		if got := nxos.Clean("show x\nrow\n"+prompt+"\n", "show x", prompt); got != "row" {
			t.Error("recorded NX-OS prompt retained")
		}
	}
}
