package nxos

import (
	"strings"
	"testing"
)

func TestIPv4PointCommand(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"::1", "blue"}, {"::ffff:10.1.1.1", "blue"}, {"10.1.1.0/24", "blue"}, {"10.1.1.1", "all"}, {"10.1.1.1", "ALL"}, {"10.1.1.1", ""}, {"10.1.1.1", "blue | section"}, {"10.1.1.1", "blue\n"}, {"10.1.1.1", "blue; red"}} {
		if _, err := IPRouteCommand(pair[0], pair[1]); err == nil {
			t.Fatalf("accepted %#v", pair)
		}
	}
	cmd, err := IPRouteCommand("192.0.2.1", "abc-123")
	if err != nil || cmd != "show ip route 192.0.2.1 vrf abc-123" {
		t.Fatalf("command %q: %v", cmd, err)
	}
}

func TestIPv4PointEvidence(t *testing.T) {
	t.Parallel()
	const header = "IP Route Table for VRF \"blue\"\n'*' denotes best ucast next-hop\n"
	const prefix = "192.0.2.0/24, ubest/mbest: 1/0\n"
	const hop = "  *via 203.0.113.1, Eth1/1, [110/40], 03h, ospf-2, intra\n"
	const route = header + prefix + hop
	for _, tc := range []struct{ name, body, want string }{
		{"best", route, "forward"},
		{"recursive", header + prefix + " *via 203.0.113.1, [200/0], 03h, bgp-1", "recursive"},
		{"vxlan", header + prefix + " *via 203.0.113.1%default, [200/0], 03h, bgp-1, internal, segid: 410 encap: VXLAN", "vxlan"},
		{"discard", header + prefix + " *via Null0, [1/0], 00:10:03, static", "discard"},
		{"connected", header + prefix + " *via 192.0.2.2, Vlan20, [0/0], 3d, direct", "direct"},
		{"negative", header + "Route not found", "none"},
		{"wrong-VRF", strings.Replace(route, "blue", "red", 1), ""},
		{"unrelated", strings.Replace(route, "192.0.2", "192.0.3", 1), ""},
		{"truncated", header + prefix, ""},
		{"mcast", strings.Replace(route, "*via", "**via", 1), ""},
		{"not-selected", strings.Replace(route, "*via", "via", 1), ""},
		{"duplicate", strings.Replace(route+hop, "1/0", "2/0", 1), ""},
		{"contradictory", route + "Route not found", ""},
		{"partial", route + "--More--", ""},
		{"overflow", strings.Replace(route, "110/40", "110/4294967296", 1), ""},
		{"multiple", route + prefix + hop, ""},
		{"missing", header, ""},
		{"refused", "% Invalid command", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := ParseIPRoute(tc.body, "192.0.2.15", "blue")
			if tc.want == "" {
				if err == nil {
					t.Fatalf("malformed response accepted: %+v", r)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "none" {
				if r.Prefix.IsValid() || len(r.NextHops) != 0 {
					t.Fatalf("expected explicit absence: %+v", r)
				}
				return
			}
			if r.Prefix.String() != "192.0.2.0/24" || r.Default || len(r.NextHops) != 1 || r.NextHops[0].Action != tc.want {
				t.Fatalf("unexpected route: %+v", r)
			}
		})
	}
	r, err := ParseIPRoute(header+"0.0.0.0/0, ubest/mbest: 2/1\n"+hop+strings.Replace(hop, "113.1", "113.2", 1)+strings.Replace(hop, "*via", "**via", 1), "192.0.2.15", "blue")
	if err != nil || !r.Default || len(r.NextHops) != 2 || r.NextHops[0].Metric != 40 || r.NextHops[1].Preference != 110 || r.NextHops[1].Address != "203.0.113.2" {
		t.Fatalf("ECMP: %+v, %v", r, err)
	}
}
