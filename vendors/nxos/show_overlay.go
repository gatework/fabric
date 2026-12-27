package nxos

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

var nveInterface = regexp.MustCompile("^nve[0-9]{1,8}$")

func validNVEState(state string) bool { return state == "Up" || state == "Down" }

func endpointAddress(text string) (string, bool) {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return "", false
	}
	return addr.String(), true
}

func parseNVEPeers(st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.NVEPeers = []device.NVEPeer{}
	counts := map[string]int{}
	for line := range parse.Lines(text) {
		t := strings.TrimSpace(line.Text)
		f := strings.Fields(t)
		switch {
		case t == "" || dashes(t):
		case strings.HasPrefix(t, "Interface") && strings.Contains(t, "Peer-IP"):
			r.header = true
		case r.header && len(f) >= 3 && strings.HasPrefix(f[0], "nve"):
			peer, ok := endpointAddress(f[1])
			if !ok {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			counts[peer]++
			if counts[peer] > 1 || !nveInterface.MatchString(f[0]) || !validNVEState(f[2]) {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			p := device.NVEPeer{Interface: f[0], Peer: peer, State: f[2], Up: f[2] == "Up"}
			if len(f) > 3 {
				p.LearnType = f[3]
			}
			if len(f) > 4 {
				p.Uptime = f[4]
			}
			if len(f) > 5 {
				p.RouterMAC, _ = fabric.ParseMAC(f[5])
			}
			st.NVEPeers = append(st.NVEPeers, p)
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	// Competing claims cannot establish either an up or a down peer.
	st.NVEPeers = slices.DeleteFunc(st.NVEPeers, func(p device.NVEPeer) bool { return counts[p.Peer] > 1 })
	// Spines with NVE enabled but no peers print only the header.
	return r
}

var nveVNIRow = regexp.MustCompile(`^(nve\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(L[23])\s+\[([^\]]*)\]\s*(\S*)`)

func parseNVEVNIs(st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.NVEVNIs = []device.NVEVNI{}
	counts := map[fabric.VNI]int{}
	legend := true
	for line := range parse.Lines(text) {
		t := strings.TrimSpace(line.Text)
		switch {
		case t == "" || dashes(t):
		case strings.HasPrefix(t, "Interface") && strings.Contains(t, "VNI"):
			r.header, legend = true, false
		case legend:
			// Codes legend before the header.
		case r.header:
			m := nveVNIRow.FindStringSubmatch(t)
			if m == nil {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			vni, err := fabric.ParseVNI(m[2])
			if err != nil {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			counts[vni]++
			if counts[vni] > 1 || !nveInterface.MatchString(m[1]) || !validNVEState(m[4]) || strings.TrimSpace(m[7]) == "" {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			if m[6] == "L2" {
				if _, err := fabric.ParseVLAN(m[7]); err != nil {
					r.scan.Issue(parse.IssueUnparsed, line.Number)
					continue
				}
			}
			st.NVEVNIs = append(st.NVEVNIs, device.NVEVNI{
				Interface: m[1], VNI: vni, McastGroup: m[3], State: m[4], Up: m[4] == "Up",
				Mode: m[5], Layer: m[6], Domain: m[7], Flags: m[8],
			})
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	st.NVEVNIs = slices.DeleteFunc(st.NVEVNIs, func(v device.NVEVNI) bool { return counts[v.VNI] > 1 })
	return r
}

var (
	bgpRouterID = regexp.MustCompile(`router identifier (\S+), local AS number (\S+)`)
	bgpPeers    = regexp.MustCompile(`config peers (\d+), capable peers (\d+)`)
)

func parseBGPSummary(st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.BGP = device.BGPSummary{Neighbors: []device.BGPNeighbor{}}
	table := ""
	for line := range parse.Lines(text) {
		t := strings.TrimSpace(line.Text)
		f := strings.Fields(t)
		switch {
		case t == "":
			table = ""
		case bgpRouterID.MatchString(t):
			m := bgpRouterID.FindStringSubmatch(t)
			st.BGP.RouterID = m[1]
			st.BGP.LocalAS, _ = fabric.ParseASN(m[2])
		case bgpPeers.MatchString(t):
			m := bgpPeers.FindStringSubmatch(t)
			st.BGP.ConfigPeers, st.BGP.CapablePeers = atoi(m[1]), atoi(m[2])
			r.header = true
		case strings.HasPrefix(t, "Neighbor") && strings.Contains(t, "State/PfxRcd"):
			table, r.header = "sessions", true
		case strings.HasPrefix(t, "Neighbor") && strings.Contains(t, "Type-2"):
			table = "types"
		case strings.HasPrefix(t, "BGP ") || strings.Contains(t, "network entries"):
		case table == "sessions" && len(f) >= 10:
			st.BGP.Neighbors = append(st.BGP.Neighbors, bgpNeighbor(f))
		case table == "types":
			// The per-route-type breakdown repeats the prefix count.
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	// Dynamic (prefix) neighbors make "config peers" exceed the listed
	// sessions, but every capable peer must be listed.
	if len(st.BGP.Neighbors) < st.BGP.CapablePeers {
		r.scan.Issue(IssueCountMismatch, 0)
	}
	return r
}

func bgpNeighbor(f []string) device.BGPNeighbor {
	n := device.BGPNeighbor{Address: f[0], UpDown: f[8]}
	n.AS, _ = fabric.ParseASN(f[2])
	last := strings.Join(f[9:], " ")
	if pfx := atoiStrict(last); pfx >= 0 {
		n.Established, n.Prefixes = true, pfx
	} else {
		n.State = last
	}
	return n
}

// atoiStrict returns the number or -1.
func atoiStrict(s string) int {
	if !isDigits(s) {
		return -1
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

var (
	ospfProcess = regexp.MustCompile(`^OSPF Process ID (\S+) VRF (\S+)`)
	ospfRow     = regexp.MustCompile(`^(\S+)\s+(\d+)\s+(\S+(?:/\s*\S+)?)\s+(\S+)\s+(\S+)\s+(\S+)$`)
)

func parseOSPF(st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.OSPF = []device.OSPFNeighbor{}
	process, vrf := "", ""
	start, expected := 0, -1
	seen := map[string]bool{}
	finish := func() {
		if process != "" && expected != len(st.OSPF)-start {
			r.scan.Issue(IssueCountMismatch, 0)
		}
	}
	for line := range parse.Lines(text) {
		t := strings.TrimSpace(line.Text)
		switch {
		case t == "":
		case ospfProcess.MatchString(t):
			finish()
			start, expected = len(st.OSPF), -1
			m := ospfProcess.FindStringSubmatch(t)
			process, vrf = m[1], m[2]
			r.header = true
		case process != "" && strings.HasPrefix(t, "Total number of neighbors"):
			_, count, ok := strings.Cut(t, ":")
			if !ok || expected != -1 {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
			}
			expected = atoiStrict(strings.TrimSpace(count))
		case process != "" && strings.HasPrefix(t, "Neighbor ID"):
		case process != "" && ospfRow.MatchString(t):
			m := ospfRow.FindStringSubmatch(t)
			name, _ := device.CanonicalInterface(m[6])
			n := device.OSPFNeighbor{
				Process: process, VRF: vrf, RouterID: m[1], State: m[3],
				Full: strings.HasPrefix(m[3], "FULL"), Address: m[5], Interface: name,
			}
			if _, err := netip.ParseAddr(n.RouterID); err != nil || seen[n.Key()] {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			seen[n.Key()] = true
			st.OSPF = append(st.OSPF, n)
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	finish()
	return r
}
