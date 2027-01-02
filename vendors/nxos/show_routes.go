package nxos

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

var routePort = regexp.MustCompile(`(?i)^(?:eth(?:ernet)?[1-9][0-9]{0,7}(?:/[1-9][0-9]{0,7}){1,2}|po(?:rt-channel)?[1-9][0-9]{0,7})$`)

// ValidRoutePort accepts only complete Ethernet and bundle next-hop names.
func ValidRoutePort(name string) bool { return routePort.MatchString(name) }

// Reject the whole malformed ECMP route and retain verified sibling rows.
// Retain local names as printed. Remote addresses use the same canonical
// representation as the peer and endpoint tables.
func nextHops(producer, column string) ([]string, bool) {
	local := strings.EqualFold(producer, "Local") || strings.EqualFold(producer, "HMM")
	out := make([]string, 0, 1)
	for part := range strings.SplitSeq(column, ",") {
		hop, label, labeled := strings.Cut(strings.TrimSpace(part), "(Label:")
		if labeled {
			value, closed := strings.CutSuffix(label, ")")
			if _, err := strconv.ParseUint(strings.TrimSpace(value), 10, 24); !closed || err != nil {
				return nil, false
			}
			hop = strings.TrimSpace(hop)
		}
		if local {
			if !strings.EqualFold(hop, "Local") && !ValidRoutePort(hop) {
				return nil, false
			}
		} else {
			addr, ok := endpointAddress(hop)
			if !ok {
				return nil, false
			}
			hop = addr
		}
		out = append(out, hop)
	}
	return out, true
}

func routeHeader(line string, withIP bool) (ipFirst, valid bool) {
	cols := strings.Join(strings.Fields(strings.ToLower(line)), " ")
	cols = strings.ReplaceAll(cols, "mac address", "mac")
	cols = strings.ReplaceAll(cols, "seq no", "seq")
	cols = strings.ReplaceAll(cols, "next-hops", "nexthop")
	switch cols {
	case "topology mac prod flags seq nexthop":
		return false, !withIP
	case "topology mac host ip prod flags seq nexthop":
		return true, withIP
	case "topology mac prod flags seq host ip nexthop":
		return false, withIP
	}
	return false, false
}

func parseL2Routes(ctx context.Context, st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.L2Routes = make([]device.L2Route, 0, rowCapacity(text))
	legend := true
	var tok tokens
	for line := range showLines(ctx, text) {
		t := strings.TrimSpace(line.Text)
		switch {
		case t == "" || dashes(t):
			continue
		case strings.HasPrefix(t, "Topology"):
			_, r.header = routeHeader(t, false)
			legend = !r.header
			if legend {
				r.scan.Issue(IssueHeaderMissing, line.Number)
			}
			continue
		case legend:
			continue
		}
		f := tok.splitN(t, 6)
		switch {
		case len(f) >= 6 && isMAC(f[1]):
			seq := atoiStrict(f[4])
			hops, ok := nextHops(f[2], f[5])
			if _, err := fabric.ParseVLAN(f[0]); err != nil || seq < 0 || !ok {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			st.L2Routes = append(st.L2Routes, device.L2Route{
				Topology: f[0], MAC: fabric.MAC(strings.ToLower(f[1])), Producer: f[2], Flags: f[3],
				Sequence: seq, NextHops: hops,
			})
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	return r
}

// parseMACIPs reads both column orders: newer releases put "Host IP" after
// the MAC, 7.0(3)I7 puts it after "Seq No". The header decides.
func parseMACIPs(ctx context.Context, st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.MACIPs = make([]device.MACIPRoute, 0, rowCapacity(text))
	legend, ipFirst := true, true
	var tok tokens
	for line := range showLines(ctx, text) {
		t := strings.TrimSpace(line.Text)
		switch {
		case t == "" || dashes(t):
			continue
		case strings.HasPrefix(t, "Topology"):
			ipFirst, r.header = routeHeader(t, true)
			legend = !r.header
			if legend {
				r.scan.Issue(IssueHeaderMissing, line.Number)
			}
			continue
		case legend:
			continue
		}
		f := tok.splitN(t, 7)
		switch {
		case len(f) >= 7 && isMAC(f[1]):
			e := device.MACIPRoute{Topology: f[0], MAC: fabric.MAC(strings.ToLower(f[1]))}
			if ipFirst {
				e.IP, e.Producer, e.Flags, e.Sequence = f[2], f[3], f[4], atoiStrict(f[5])
			} else {
				e.Producer, e.Flags, e.Sequence, e.IP = f[2], f[3], atoiStrict(f[4]), f[5]
			}
			ip, ok := endpointAddress(e.IP)
			hops, valid := nextHops(e.Producer, f[6])
			if _, err := fabric.ParseVLAN(f[0]); err != nil || !ok || !valid || e.Sequence < 0 {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			e.IP = ip
			e.NextHops = hops
			st.MACIPs = append(st.MACIPs, e)
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	return r
}

func parseCDP(ctx context.Context, st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	st.Neighbors = []device.CDPNeighbor{}
	var cur *device.CDPNeighbor
	inMgmt := false
	flush := func() {
		if cur == nil {
			return
		}
		if cur.DeviceID == "" || cur.LocalPort == "" || cur.RemotePort == "" {
			r.scan.Issue(parse.IssueUnparsed, 0)
		} else {
			st.Neighbors = append(st.Neighbors, *cur)
		}
		cur = nil
	}
	for line := range showLines(ctx, text) {
		t := strings.TrimSpace(line.Text)
		switch {
		case strings.HasPrefix(t, "Device ID:"):
			flush()
			r.header = true
			cur = &device.CDPNeighbor{DeviceID: strings.TrimSpace(strings.TrimPrefix(t, "Device ID:"))}
			inMgmt = false
		case cur == nil:
		case strings.HasPrefix(t, "System Name:"):
			cur.SystemName = strings.TrimSpace(strings.TrimPrefix(t, "System Name:"))
		case strings.HasPrefix(t, "Platform:"):
			p, _, _ := strings.Cut(strings.TrimPrefix(t, "Platform:"), ",")
			cur.Platform = strings.TrimSpace(p)
		case strings.HasPrefix(t, "Interface:"):
			local, remote, _ := strings.Cut(strings.TrimPrefix(t, "Interface:"), ",")
			cur.LocalPort, _ = device.CanonicalInterface(local)
			_, port, _ := strings.Cut(remote, ":")
			cur.RemotePort = strings.TrimSpace(port)
		case strings.HasPrefix(t, "Mgmt address"):
			inMgmt = true
		case strings.HasPrefix(t, "IPv4 Address:"):
			addr := strings.TrimSpace(strings.TrimPrefix(t, "IPv4 Address:"))
			if inMgmt {
				cur.MgmtAddress = addr
			} else if cur.Address == "" {
				cur.Address = addr
			}
		}
	}
	flush()
	return r
}

// A count trailer distinguishes a complete LLDP table from a truncated block.
func parseLLDP(ctx context.Context, st *device.State, text string) *result {
	r := &result{}
	st.LLDP = nil
	var cur *device.LLDPNeighbor
	flush := func() {
		if cur == nil {
			return
		}
		if cur.Chassis == "" || cur.LocalPort == "" || cur.RemotePort == "" {
			r.scan.Issue(parse.IssueUnparsed, 0)
		} else {
			st.LLDP = append(st.LLDP, *cur)
		}
		cur = nil
	}
	inDesc := false
	for line := range showLines(ctx, text) {
		key, v, ok := strings.Cut(strings.TrimSpace(line.Text), ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		v = strings.TrimSpace(v)
		if inDesc && key != "time remaining" {
			continue
		}
		switch key {
		case "chassis id":
			flush()
			cur = &device.LLDPNeighbor{Chassis: v}
		case "total entries displayed":
			flush()
			count, err := strconv.Atoi(v)
			if err != nil || count != len(st.LLDP) || r.header {
				r.scan.Issue(IssueCountMismatch, line.Number)
			}
			r.header = true
		default:
			if cur == nil {
				continue
			}
			switch key {
			case "system description":
				inDesc = true
			case "time remaining":
				inDesc = false
			case "system name":
				if !strings.EqualFold(v, "not advertised") && !strings.EqualFold(v, "null") {
					cur.SystemName = v
				}
			case "local port id":
				cur.LocalPort = v
			case "port id":
				cur.RemotePort = v
			}
		}
	}
	if cur != nil {
		r.scan.Issue(IssueCountMismatch, 0)
	}
	return r
}
