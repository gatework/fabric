package nxos

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/parse"
	nxparse "github.com/gatework/netparse/nxos"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

var vpcField = regexp.MustCompile(`^([A-Za-z][\w ./()-]*?)\s*:\s*(.*)$`)

func parseVPC(ctx context.Context, st *device.State, text string) *result {
	r := &result{empty: blank(text)}
	v := &device.VPCStatus{PeerLinks: []device.VPCLink{}, Members: []device.VPCMember{}}
	section := "head"
	seen := map[string]bool{}
	var pendingNA bool
	expected := -1
	st.VPC = nil
	var cols columns
	for line := range showLines(ctx, text) {
		raw := strings.TrimRight(line.Text, " ")
		t := strings.TrimSpace(raw)
		switch {
		case section == "note":
		case t == "" || dashes(t) || t == "Legend:" || strings.HasPrefix(t, "(*)"):
		case t == "vPC Peer-link status":
			section = "peer"
		case t == "vPC status":
			section = "members"
		case strings.HasPrefix(t, "Please check"):
			section = "note"
		case section == "head" && vpcField.MatchString(t):
			m := vpcField.FindStringSubmatch(t)
			key, value := strings.ToLower(m[1]), strings.TrimSpace(m[2])
			if seen[key] || !validVPCField(key, value) {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			seen[key] = true
			if key == "number of vpcs configured" {
				expected = atoiStrict(value)
			}
			vpcHead(v, key, value)
			r.header = v.DomainID > 0
		case section == "peer" && strings.HasPrefix(t, "id"):
			cols, _ = newColumns(raw, "id", "Port", "Status", "Active vlans")
		case section == "members" && strings.HasPrefix(t, "Id"):
			cols, _ = newColumns(raw, "Id", "Port", "Status", "Consistency", "Reason", "Active vlans")
		case section == "peer" && len(cols.starts) == 4:
			if !vpcPeerRow(v, cols.cells(raw)) {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
			}
		case section == "members" && len(cols.starts) == 6:
			if !vpcMemberRow(v, cols.cells(raw), &pendingNA) {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
			}
		default:
			r.scan.Issue(parse.IssueUnparsed, line.Number)
		}
	}
	if r.header {
		if pendingNA {
			r.scan.Issue(parse.IssueUnparsed, 0)
		}
		validateVPC(r, v, expected, seen)
		st.VPC = v
	}
	return r
}

func validVPCField(key, value string) bool {
	switch key {
	case "configuration consistency status", "per-vlan consistency status", "type-2 consistency status":
		return strings.EqualFold(value, "success") || strings.EqualFold(value, "failed")
	case "virtual-peerlink mode":
		return strings.EqualFold(value, "enabled") || strings.EqualFold(value, "disabled")
	default:
		return true
	}
}

func validateVPC(r *result, v *device.VPCStatus, expected int, seen map[string]bool) {
	for _, key := range []string{"configuration consistency status", "per-vlan consistency status",
		"type-2 consistency status", "virtual-peerlink mode"} {
		if !seen[key] {
			r.scan.Issue(IssueHeaderMissing, 0)
		}
	}
	if v.PeerStatus == "" || v.KeepaliveStatus == "" {
		r.scan.Issue(IssueHeaderMissing, 0)
	}
	ids := map[int]bool{}
	for _, m := range v.Members {
		ids[m.ID] = true
	}
	if len(ids) != len(v.Members) || expected != len(ids) {
		r.scan.Issue(IssueCountMismatch, 0)
	}
}

func validVPCRow(c []string) bool {
	_, kind := device.CanonicalInterface(c[1])
	return atoiStrict(c[0]) > 0 && kind == device.KindPortChannel &&
		(c[2] == "up" || c[2] == "down" || c[2] == "down*")
}

func vpcPeerRow(v *device.VPCStatus, c []string) bool {
	if c[0] == "" && c[1] == "" && c[2] == "" && len(v.PeerLinks) > 0 {
		v.PeerLinks[len(v.PeerLinks)-1].VLANs += c[3]
		return true
	}
	if !validVPCRow(c) || len(v.PeerLinks) != 0 {
		return false
	}
	l := device.VPCLink{ID: atoi(c[0]), Up: c[2] == "up", VLANs: c[3]}
	l.Port, _ = device.CanonicalInterface(c[1])
	v.PeerLinks = append(v.PeerLinks, l)
	return true
}

func vpcMemberRow(v *device.VPCStatus, c []string, pendingNA *bool) bool {
	if c[0] == "" {
		if len(v.Members) == 0 || c[1] != "" || c[2] != "" {
			return false
		}
		last := &v.Members[len(v.Members)-1]
		if *pendingNA {
			if !strings.EqualFold(c[3], "Applicable") {
				return false
			}
			last.ConsistencyNA = true
			*pendingNA = false
		} else if c[3] != "" {
			return false
		}
		last.Reason = strings.TrimSpace(last.Reason + " " + c[4])
		last.VLANs += c[5]
		return true
	}
	if *pendingNA || !validVPCRow(c) {
		return false
	}
	m := device.VPCMember{ID: atoi(c[0]), Up: c[2] == "up", ViaPeer: c[2] == "down*", Reason: c[4], VLANs: c[5]}
	switch strings.ToLower(c[3]) {
	case "success":
		m.Consistent = true
	case "failed":
	case "not":
		// Narrow NX-OS columns wrap "Not Applicable" across two rows.
		*pendingNA = true
	case "not applicable":
		m.ConsistencyNA = true
	default:
		return false
	}
	m.Port, _ = device.CanonicalInterface(c[1])
	v.Members = append(v.Members, m)
	return true
}

func vpcHead(v *device.VPCStatus, key, val string) {
	lower := strings.ToLower(val)
	switch key {
	case "vpc domain id":
		v.DomainID = atoi(strings.Fields(val + " 0")[0])
	case "peer status":
		v.PeerStatus, v.PeerOK = val, lower == "peer adjacency formed ok"
	case "vpc keep-alive status":
		v.KeepaliveStatus, v.KeepaliveOK = val, lower == "peer is alive"
	case "configuration consistency status":
		v.ConsistencyOK = lower == "success"
	case "per-vlan consistency status":
		v.PerVLANConsistent = lower == "success"
	case "type-2 consistency status":
		v.Type2Consistent = lower == "success"
	case "vpc role":
		v.Role = val
	case "virtual-peerlink mode":
		v.VirtualPeerLink = lower == "enabled"
	}
}

func parseInterfaces(ctx context.Context, st *device.State, text string) *result {
	r := &result{}
	capacity := rowCapacity(text)
	st.Interfaces = make([]device.InterfaceStatus, 0, capacity)
	counts := make(map[string]int, capacity)
	var fields []string
	for line := range showLines(ctx, text) {
		t := strings.TrimSpace(line.Text)
		fields = slices.AppendSeq(fields[:0], strings.FieldsSeq(t))
		f := fields
		if t == "" || dashes(t) {
			continue
		}
		name, kind := device.CanonicalInterface(f[0])
		if kind == device.KindOther {
			if isHeaderWord(f[0]) {
				r.header = r.header || strings.Contains(t, "Status")
				continue
			}
			r.scan.Issue(parse.IssueUnparsed, line.Number)
			continue
		}
		s, ok := interfaceRow(name, kind, f)
		counts[name]++
		if !ok || counts[name] > 1 {
			r.scan.Issue(parse.IssueUnparsed, line.Number)
			continue
		}
		st.Interfaces = append(st.Interfaces, s)
	}
	st.Interfaces = slices.DeleteFunc(st.Interfaces, func(s device.InterfaceStatus) bool { return counts[s.Name] > 1 })
	return r
}

func isHeaderWord(w string) bool {
	switch w {
	case "Port", "Ethernet", "Interface", "Port-channel":
		return true
	default:
		return false
	}
}

// interfaceRow reads one row; the status column moves with the section.
func interfaceRow(name string, kind device.InterfaceKind, f []string) (device.InterfaceStatus, bool) {
	at := map[device.InterfaceKind]int{
		device.KindEthernet: 4, device.KindPortChannel: 4, device.KindMgmt: 2,
		device.KindLoopback: 1, device.KindSVI: 2, device.KindNVE: 1,
	}[kind]
	if at >= len(f) {
		return device.InterfaceStatus{}, false
	}
	switch f[at] {
	case "up", "down", "admin-down", "suspended", "err-disabled", "disabled", "inactive":
	default:
		return device.InterfaceStatus{}, false
	}
	s := device.InterfaceStatus{Name: name, Status: f[at], Up: f[at] == "up"}
	switch kind {
	case device.KindEthernet, device.KindPortChannel:
		if len(f) < 8 {
			return s, false
		}
		s.VLAN, s.Mode = f[1], f[3]
		s.Reason = strings.Join(f[5:len(f)-2], " ")
		s.Speed = f[len(f)-2]
		if kind == device.KindEthernet {
			member := f[len(f)-1]
			if member != "--" {
				s.PortChannel = atoiStrict(member)
				if s.PortChannel < 1 || s.PortChannel > 4096 {
					return s, false
				}
			}
		}
	case device.KindSVI, device.KindNVE:
		s.Reason = strings.Join(f[at+1:], " ")
	case device.KindMgmt, device.KindLoopback, device.KindOther:
	}
	return s, true
}

func parsePortChannels(ctx context.Context, st *device.State, text string) *result {
	summary, err := nxparse.DecodePortChannels(ctx, parse.Lines(text), parse.Limits{})
	if err != nil {
		r := &result{header: true}
		r.scan.Fail(cmp.Or(string(capture.ParseFailure(err)), "port_channel_input_failed"))
		return r
	}
	r := &result{header: summary.Header}
	for _, n := range summary.IssueLines {
		r.scan.Issue(parse.IssueUnparsed, n)
	}
	st.PortChannels = make([]device.PortChannel, 0, len(summary.Groups))
	for _, g := range summary.Groups {
		pc := device.PortChannel{Group: g.Number, Flags: string(g.State), Up: g.State.Up(), Protocol: string(g.Protocol), Members: make([]device.PortChannelMember, 0, len(g.Members))}
		pc.Name, _ = device.CanonicalInterface(g.Name)
		for _, m := range g.Members {
			port, _ := device.CanonicalInterface(m.Name)
			pc.Members = append(pc.Members, device.PortChannelMember{Port: port, Flag: string(m.Flag), Bundled: m.Flag == nxparse.Bundled})
		}
		st.PortChannels = append(st.PortChannels, pc)
	}
	return r
}

func parseMACs(ctx context.Context, st *device.State, text string) *result {
	r := &result{}
	st.MACs = make([]device.MACEntry, 0, rowCapacity(text))
	legend := true
	var tok tokens
	for line := range showLines(ctx, text) {
		t := strings.TrimSpace(line.Text)
		switch {
		case t == "" || dashes(t):
		case strings.HasPrefix(t, "VLAN") && strings.Join(strings.Fields(t), " ") == "VLAN MAC Address Type age Secure NTFY Ports":
			r.header, legend = true, false
		case legend && macLegend(t):
		default:
			e, ok := macRow(tok.split(t))
			if !ok {
				r.scan.Issue(parse.IssueUnparsed, line.Number)
				continue
			}
			st.MACs = append(st.MACs, e)
		}
	}
	return r
}

func macLegend(t string) bool {
	return t == "Legend:" || strings.HasPrefix(t, "* - ") || strings.HasPrefix(t, "age - ") ||
		strings.HasPrefix(t, "(T) - ") || strings.HasPrefix(t, "(NA)- ") || strings.HasPrefix(t, "TL - ")
}

var macPort = regexp.MustCompile(`^(?i:(Eth(ernet)?[0-9]+(/[0-9]+){1,2}|Po(rt-channel)?[0-9]+|Lo(opback)?[0-9]+|Vlan[0-9]+|sup-eth[0-9]+))(\(R\))?$`)

// macRow reads "[marker] VLAN MAC type age secure ntfy port...".
func macRow(f []string) (device.MACEntry, bool) {
	var e device.MACEntry
	if len(f) > 0 && isMACMarker(f[0]) {
		e.Marker, f = f[0], f[1:]
		e.PeerLearned = strings.Contains(e.Marker, "+")
	}
	if len(f) < 7 || (!isDigits(f[0]) && f[0] != "-") || !isMAC(f[1]) {
		return e, false
	}
	e.MAC = fabric.MAC(strings.ToLower(f[1]))
	e.Type = f[2]
	if v, err := fabric.ParseVLAN(f[0]); err == nil {
		e.VLAN = v
	} else if f[0] != "-" {
		return e, false
	}
	port := f[6]
	if len(f) > 7 {
		port = strings.Join(f[6:], " ")
	}
	switch {
	case strings.HasPrefix(port, "nve") && strings.HasSuffix(port, ")"):
		name, remote, ok := strings.Cut(strings.TrimSuffix(port, ")"), "(")
		if !ok || !isDigits(strings.TrimPrefix(name, "nve")) {
			return e, false
		}
		remote, ok = endpointAddress(remote)
		if !ok {
			return e, false
		}
		e.RemoteVTEP = remote
	case macPort.MatchString(port):
		port, _ = device.CanonicalInterface(strings.TrimSuffix(port, "(R)"))
	case strings.EqualFold(strings.TrimSuffix(port, "(R)"), "vPC Peer-Link"):
		e.PeerLearned = true
	case len(f) == 8 && strings.HasPrefix(port, "Lo") && macPort.MatchString(f[6]) &&
		macPort.MatchString(strings.Trim(f[7], "()")):
	default:
		return e, false
	}
	e.Port = port
	return e, true
}
