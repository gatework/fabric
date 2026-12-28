package operator

import (
	"context"
	"net/netip"
	"regexp"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
)

// modelRow is a public projection, independent of the private switch and its
// configuration. Optional zero counts and negative states must survive JSON.
type modelRow struct {
	Interface       string `json:"interface,omitempty"`
	VNI             uint32 `json:"vni,omitempty"`
	Layer           string `json:"layer,omitempty"`
	VLAN            uint16 `json:"vlan,omitempty"`
	Up              *bool  `json:"up,omitempty"`
	Peer            string `json:"peer,omitempty"`
	ASN             uint32 `json:"asn,omitempty"`
	Established     *bool  `json:"established,omitempty"`
	Prefixes        *int   `json:"prefixes,omitempty"`
	Members         *int   `json:"members,omitempty"`
	Bundled         *int   `json:"bundled,omitempty"`
	MAC             string `json:"mac,omitempty"`
	PeerLearned     *bool  `json:"peer_learned,omitempty"`
	RemoteVTEP      string `json:"remote_vtep,omitempty"`
	IP              string `json:"ip,omitempty"`
	NextHops        *int   `json:"next_hops,omitempty"`
	Full            *bool  `json:"full,omitempty"`
	RemotePort      string `json:"remote_port,omitempty"`
	DomainID        int    `json:"domain_id,omitempty"`
	PeerOK          *bool  `json:"peer_ok,omitempty"`
	KeepaliveOK     *bool  `json:"keepalive_ok,omitempty"`
	VirtualPeerLink *bool  `json:"virtual_peer_link,omitempty"`
	PeerLink        *bool  `json:"peer_link,omitempty"`
	MemberID        int    `json:"member_id,omitempty"`
	Consistent      *bool  `json:"consistent,omitempty"`
	ActiveVLANs     string `json:"active_vlans,omitempty"`
	VLANs           *int   `json:"vlans,omitempty"`
	VRFs            *int   `json:"vrfs,omitempty"`
	Interfaces      *int   `json:"interfaces,omitempty"`
	EVPNVNIs        *int   `json:"evpn_vnis,omitempty"`
}

func modelOperation(s scope) op.Operation {
	return replay.Model("fabric", "从指定采集批次读取一台交换机的配置统计、接口、vPC、OSPF、CDP、NVE、EVPN、端口聚合和转发表，不返回原始配置。", s.environment, s.bound,
		[]string{"nve_vnis", "nve_peers", "bgp", "port_channels", "mac", "interfaces", "vpc", "ospf", "cdp", "mac_ips", "l2routes", "config"}, decodeModel)
}

func decodeModel(ctx context.Context, req replay.Request) (replay.Page[modelRow], error) {
	var page replay.Page[modelRow]
	if err := ctx.Err(); err != nil {
		return page, err
	}
	platform := req.Member.Device.Platform
	if platform != nxos.Platform && platform != "nxos" {
		page.Gaps = []string{"unsupported_platform"}
		return page, nil
	}
	dim := map[string]evidence.Dimension{
		"nve_vnis": device.DimNVEVNIs, "nve_peers": device.DimNVEPeers,
		"bgp": device.DimBGP, "port_channels": device.DimPortChannels, "mac": device.DimMACs,
		"interfaces": device.DimInterfaces, "vpc": device.DimVPC, "ospf": device.DimOSPF, "cdp": device.DimCDP,
		"mac_ips": device.DimMACIPs, "l2routes": device.DimL2Routes, "config": device.DimConfig,
	}[req.Table]
	command, err := (nxos.Profile{}).Command(dim)
	if err != nil {
		return page, op.ErrArguments
	}
	status := modelCoverage(req.Member.Receipt, dim, command)
	if !status.Usable() {
		page.Gaps = []string{"table_unavailable"}
		return page, nil
	}
	raw, ids, gaps := req.Select([]string{command})
	page.Evidence, page.Gaps = ids, gaps
	if len(raw.Outputs) != 1 {
		return page, ctx.Err()
	}
	var sw device.Switch
	nxos.Observe(ctx, &sw, dim, nxos.Text(ctx, raw.Outputs[0]))
	if err := ctx.Err(); err != nil {
		return replay.Page[modelRow]{}, err
	}
	decoded := sw.Coverage.Status(dim)
	if !decoded.Usable() {
		for _, issue := range sw.Issues[dim] {
			if issue.Code == string(failure.CodeLimit) {
				page.Gaps = append(page.Gaps, issue.Code)
				return page, nil
			}
		}
		page.Gaps = append(page.Gaps, "table_unavailable")
		return page, nil
	}
	if !status.Complete() || !decoded.Complete() {
		page.Gaps = append(page.Gaps, "table_partial")
	}
	if err := projectState(ctx, &sw, dim, req, &page); err != nil {
		return replay.Page[modelRow]{}, err
	}
	return page, nil
}

// Conditional runs attest issued probes under "commands". Newer producers
// also attest some tables separately. Both must agree on the selected probe.
func modelCoverage(receipt cache.Receipt, dim evidence.Dimension, command string) evidence.Status {
	seen := make(map[evidence.Dimension]bool)
	status := evidence.StatusComplete
	for _, d := range receipt.Dimensions {
		if d.Dimension != dim && d.Dimension != "commands" {
			continue
		}
		if seen[d.Dimension] || !d.Status.Usable() || !d.Source.Available() {
			return evidence.StatusFailed
		}
		seen[d.Dimension] = true
		status = evidence.Worse(status, d.Status)
		if d.Dimension == dim || len(d.Commands) == 1 {
			if !d.MatchesCommand(command) {
				return evidence.StatusFailed
			}
			continue
		}
		found := false
		for _, c := range d.Commands {
			if c.Command != command {
				continue
			}
			if found || c.Digest == "" {
				return evidence.StatusFailed
			}
			found = true
		}
		if !found {
			return evidence.StatusNotRequested
		}
	}
	if len(seen) == 0 {
		return evidence.StatusNotRequested
	}
	return status
}

// Keep the page bounded even for large forwarding tables. Rejected rows
// contribute neither to the offset nor to the count of usable rows.
func projectState(ctx context.Context, sw *device.Switch, dim evidence.Dimension, req replay.Request, page *replay.Page[modelRow]) error {
	st := &sw.State
	rejected := false
	add := func(row modelRow, valid bool) {
		if !valid {
			rejected = true
			return
		}
		page.Add(req, row)
	}
	switch dim {
	case device.DimNVEVNIs:
		for _, v := range st.NVEVNIs {
			add(vniRow(v))
		}
	case device.DimNVEPeers:
		for _, p := range st.NVEPeers {
			peer := modelAddress(p.Peer)
			add(modelRow{Interface: p.Interface, Peer: peer, Up: &p.Up},
				nvePort.MatchString(p.Interface) && peer != "" && knownState(p.State))
		}
	case device.DimBGP:
		for _, n := range st.BGP.Neighbors {
			add(neighborRow(n))
		}
	case device.DimPortChannels:
		for _, pc := range st.PortChannels {
			add(channelRow(pc))
		}
	case device.DimMACs:
		for _, entry := range st.MACs {
			if err := ctx.Err(); err != nil {
				return err
			}
			add(macRow(entry))
		}
	default:
		if err := projectAdditional(ctx, sw, dim, add); err != nil {
			return err
		}
	}
	if rejected {
		page.Gaps = append(page.Gaps, "invalid_table_row")
	}
	return ctx.Err()
}

var nvePort = regexp.MustCompile(`^nve[0-9]{1,8}$`)

func knownState(s string) bool { return s == "Up" || s == "Down" }

func vniRow(v device.NVEVNI) (modelRow, bool) {
	row := modelRow{Interface: v.Interface, VNI: uint32(v.VNI), Layer: v.Layer, Up: &v.Up}
	if !nvePort.MatchString(v.Interface) || !knownState(v.State) || !v.VNI.Valid() {
		return modelRow{}, false
	}
	if v.Layer == "L2" {
		vlan, err := fabric.ParseVLAN(v.Domain)
		row.VLAN = uint16(vlan)
		return row, err == nil
	}
	// An L3 domain contains a private VRF name.
	return row, v.Layer == "L3"
}

func modelAddress(raw string) string {
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.String()
}

func neighborRow(n device.BGPNeighbor) (modelRow, bool) {
	row := modelRow{Peer: modelAddress(n.Address), ASN: uint32(n.AS), Established: &n.Established}
	if row.Peer == "" || n.AS == 0 {
		return modelRow{}, false
	}
	if n.Established {
		row.Prefixes = &n.Prefixes
		return row, n.Prefixes >= 0
	}
	switch n.State {
	case "Idle", "Idle (Admin)", "Active", "Connect", "OpenSent", "OpenConfirm":
		return row, true
	}
	return modelRow{}, false
}

func channelRow(pc device.PortChannel) (modelRow, bool) {
	bundled := 0
	for _, m := range pc.Members {
		if m.Bundled {
			bundled++
		}
	}
	row := modelRow{Interface: pc.Name, Up: &pc.Up, Members: new(len(pc.Members)), Bundled: &bundled}
	return row, len(pc.Name) <= 32 && pc.Group > 0 && (pc.Up || strings.Contains(pc.Flags, "D"))
}

func macRow(entry device.MACEntry) (modelRow, bool) {
	mac, err := fabric.ParseMAC(string(entry.MAC))
	if err != nil {
		return modelRow{}, false
	}
	row := modelRow{MAC: string(mac), VLAN: uint16(entry.VLAN), PeerLearned: &entry.PeerLearned}
	if entry.RemoteVTEP != "" {
		row.RemoteVTEP = modelAddress(entry.RemoteVTEP)
		return row, row.RemoteVTEP != ""
	}
	// The NX-OS MAC parser admits only known interface and peer-link spellings.
	row.Interface = entry.Port
	return row, len(row.Interface) <= 64
}
