package fabric_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
)

func TestPools_NumberRangeEncoding(t *testing.T) {
	t.Parallel()
	const input = "port_channels: 3-4,1-2\nl3vnis: 70000-70002\nvlans: \"\"\n"
	var pools fabric.Pools
	if err := yaml.Unmarshal([]byte(input), &pools); err != nil {
		t.Fatal(err)
	}

	// An omitted pool uses the default. An explicitly empty one is exhausted.
	check := func(t *testing.T, p fabric.Pools) {
		t.Helper()
		if p.VPCDomains != nil || p.VLANs == nil || !p.VLANs.IsEmpty() {
			t.Fatalf("missing and empty pools changed: %+v", p)
		}
		if p.PortChannels == nil || p.PortChannels.Compact() != "1-4" ||
			p.L3VNIs == nil || p.L3VNIs.Compact() != "70000-70002" {
			t.Fatalf("pool ranges changed: %+v", p)
		}
	}
	check(t, pools)
	data, err := json.Marshal(pools)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["vpc_domains"] != nil || string(fields["vlans"]) != `""` ||
		string(fields["port_channels"]) != `"1-4"` || string(fields["l3vnis"]) != `"70000-70002"` {
		t.Fatalf("unexpected pool encoding: %s", data)
	}
	var copied fabric.Pools
	if err := json.Unmarshal(data, &copied); err != nil {
		t.Fatal(err)
	}
	check(t, copied)

	data, err = yaml.Marshal(pools)
	if err != nil {
		t.Fatal(err)
	}
	var decoded fabric.Pools
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	check(t, decoded)
}

func TestPools_NumberRangeLimit(t *testing.T) {
	t.Parallel()
	pools := fabric.Pools{VLANs: new(set.New(set.Range[uint16]{Min: 1, Max: 3}))}
	// Even repeated items count against the input limit before normalization.
	input := `{"vlans":"` + strings.Repeat("5,", 65536) + `5"}`
	if err := json.Unmarshal([]byte(input), &pools); !errors.Is(err, set.ErrLimit) {
		t.Fatalf("oversized pool error = %v", err)
	}
	if pools.VLANs == nil || pools.VLANs.Compact() != "1-3" {
		t.Fatalf("invalid input replaced the pool: %+v", pools)
	}
}
