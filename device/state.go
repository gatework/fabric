package device

import (
	"net/netip"
	"strings"

	"github.com/gatework/fabric"
)

// State is the operational state of a switch, one table per show command.
type State struct {
	NVEPeers     []NVEPeer         `json:"nve_peers"`
	NVEVNIs      []NVEVNI          `json:"nve_vnis"`
	BGP          BGPSummary        `json:"bgp"`
	OSPF         []OSPFNeighbor    `json:"ospf"`
	VPC          *VPCStatus        `json:"vpc,omitempty"`
	Interfaces   []InterfaceStatus `json:"interfaces"`
	PortChannels []PortChannel     `json:"port_channels"`
	MACs         []MACEntry        `json:"macs"`
	L2Routes     []L2Route         `json:"l2routes"`
	MACIPs       []MACIPRoute      `json:"mac_ips"`
	LLDP         []LLDPNeighbor    `json:"lldp,omitempty"`
	Neighbors    []CDPNeighbor     `json:"neighbors"`
}

// NVEPeer is one row of "show nve peers".
type NVEPeer struct {
	Interface string     `json:"interface"`
	Peer      string     `json:"peer"`
	Up        bool       `json:"up"`
	State     string     `json:"state"`
	LearnType string     `json:"learn_type,omitempty"`
	Uptime    string     `json:"uptime,omitempty"`
	RouterMAC fabric.MAC `json:"router_mac,omitempty"`
}

// NVEVNI is one row of "show nve vni".
type NVEVNI struct {
	Interface  string     `json:"interface"`
	VNI        fabric.VNI `json:"vni"`
	McastGroup string     `json:"mcast_group,omitempty"`
	Up         bool       `json:"up"`
	State      string     `json:"state"`
	Mode       string     `json:"mode,omitempty"`
	// Layer is "L2" or "L3".
	Layer string `json:"layer"`
	// Domain is the bridge domain (VLAN) or VRF name in brackets.
	Domain string `json:"domain,omitempty"`
	// Unconfigured is an explicit L2 VNI without a bridge-domain assignment.
	Unconfigured bool   `json:"unconfigured,omitempty"`
	Flags        string `json:"flags,omitempty"`
}

// BGPSummary is "show bgp l2vpn evpn summary".
type BGPSummary struct {
	RouterID     string        `json:"router_id,omitempty"`
	LocalAS      fabric.ASN    `json:"local_as,omitempty"`
	ConfigPeers  int           `json:"config_peers,omitempty"`
	CapablePeers int           `json:"capable_peers,omitempty"`
	Neighbors    []BGPNeighbor `json:"neighbors"`
}

// BGPNeighbor is one session row. Established sessions report a prefix
// count; other sessions report their state.
type BGPNeighbor struct {
	Address     string     `json:"address"`
	AS          fabric.ASN `json:"as"`
	UpDown      string     `json:"up_down,omitempty"`
	Established bool       `json:"established"`
	State       string     `json:"state,omitempty"`
	Prefixes    int        `json:"prefixes"`
}

// OSPFNeighbor is one row of "show ip ospf neighbors".
type OSPFNeighbor struct {
	Process   string `json:"process"`
	VRF       string `json:"vrf"`
	RouterID  string `json:"router_id"`
	State     string `json:"state"`
	Full      bool   `json:"full"`
	Address   string `json:"address"`
	Interface string `json:"interface"`
}

// Key identifies a single adjacency, including parallel links to the same
// router. Each field is a single token in the neighbor table.
func (n OSPFNeighbor) Key() string {
	port, _ := CanonicalInterface(n.Interface)
	return strings.Join([]string{n.VRF, n.Process, port, n.RouterID}, " ")
}

// VPCStatus is "show vpc brief".
type VPCStatus struct {
	DomainID          int         `json:"domain_id"`
	PeerOK            bool        `json:"peer_ok"`
	PeerStatus        string      `json:"peer_status"`
	KeepaliveOK       bool        `json:"keepalive_ok"`
	KeepaliveStatus   string      `json:"keepalive_status"`
	ConsistencyOK     bool        `json:"consistency_ok"`
	PerVLANConsistent bool        `json:"per_vlan_consistent"`
	Type2Consistent   bool        `json:"type2_consistent"`
	Role              string      `json:"role,omitempty"`
	VirtualPeerLink   bool        `json:"virtual_peer_link"`
	PeerLinks         []VPCLink   `json:"peer_links"`
	Members           []VPCMember `json:"members"`
}

// ReadyForAccess requires an established, consistent vPC domain. A missing
// consistency observation cannot authorize a new server attachment.
func (v *VPCStatus) ReadyForAccess(domain int) bool {
	return v != nil && domain > 0 && v.DomainID == domain && v.PeerOK && v.KeepaliveOK &&
		v.ConsistencyOK && v.PerVLANConsistent && v.Type2Consistent
}

// VPCLink is one peer-link row.
type VPCLink struct {
	ID    int    `json:"id"`
	Port  string `json:"port"`
	Up    bool   `json:"up"`
	VLANs string `json:"vlans,omitempty"`
}

// VPCMember is one vPC row.
type VPCMember struct {
	ID            int    `json:"id"`
	Port          string `json:"port"`
	Up            bool   `json:"up"`
	ViaPeer       bool   `json:"via_peer,omitempty"`
	Consistent    bool   `json:"consistent"`
	ConsistencyNA bool   `json:"consistency_not_applicable,omitempty"`
	Reason        string `json:"reason,omitempty"`
	VLANs         string `json:"vlans,omitempty"`
}

// InterfaceStatus is one row of "show interface brief".
type InterfaceStatus struct {
	Name        string `json:"name"`
	Up          bool   `json:"up"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	VLAN        string `json:"vlan,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Speed       string `json:"speed,omitempty"`
	PortChannel int    `json:"port_channel,omitempty"`
}

// PortChannel is one row of "show port-channel summary".
type PortChannel struct {
	Group    int                 `json:"group"`
	Name     string              `json:"name"`
	Flags    string              `json:"flags"`
	Up       bool                `json:"up"`
	Protocol string              `json:"protocol,omitempty"`
	Members  []PortChannelMember `json:"members"`
}

// PortChannelMember is one member port and its flag.
type PortChannelMember struct {
	Port    string `json:"port"`
	Flag    string `json:"flag"`
	Bundled bool   `json:"bundled"`
}

// MACEntry is one row of "show mac address-table".
type MACEntry struct {
	VLAN   fabric.VLAN `json:"vlan,omitzero"`
	MAC    fabric.MAC  `json:"mac"`
	Type   string      `json:"type"`
	Marker string      `json:"marker,omitempty"`
	Port   string      `json:"port"`
	// PeerLearned is set when the local table obtained this entry over a peer link.
	PeerLearned bool `json:"peer_learned,omitempty"`
	// RemoteVTEP is set for entries learned through nve1(peer).
	RemoteVTEP string `json:"remote_vtep,omitempty"`
}

// L2Route is one row of "show l2route evpn mac all".
type L2Route struct {
	Topology string     `json:"topology"`
	MAC      fabric.MAC `json:"mac"`
	Producer string     `json:"producer"`
	Flags    string     `json:"flags,omitempty"`
	Sequence int        `json:"sequence"`
	NextHops []string   `json:"next_hops"`
}

// MACIPRoute is one row of "show l2route evpn mac-ip all".
type MACIPRoute struct {
	Topology string     `json:"topology"`
	MAC      fabric.MAC `json:"mac"`
	IP       string     `json:"ip"`
	Producer string     `json:"producer"`
	Flags    string     `json:"flags,omitempty"`
	Sequence int        `json:"sequence"`
	NextHops []string   `json:"next_hops"`
}

// LLDPNeighbor identifies a remote port advertised on a local interface.
type LLDPNeighbor struct {
	Chassis    string `json:"chassis"`
	SystemName string `json:"system_name,omitempty"`
	LocalPort  string `json:"local_port"`
	RemotePort string `json:"remote_port"`
}

// CDPNeighbor is one entry of "show cdp neighbors detail".
type CDPNeighbor struct {
	DeviceID    string `json:"device_id"`
	SystemName  string `json:"system_name,omitempty"`
	Platform    string `json:"platform,omitempty"`
	LocalPort   string `json:"local_port"`
	RemotePort  string `json:"remote_port"`
	Address     string `json:"address,omitempty"`
	MgmtAddress string `json:"mgmt_address,omitempty"`
}

// Port returns the "show interface brief" row of a port by any spelling
// of its name ("Eth1/1" and "Ethernet1/1" are the same port).
func (s State) Port(name string) (InterfaceStatus, bool) {
	want, _ := CanonicalInterface(name)
	for _, p := range s.Interfaces {
		if got, _ := CanonicalInterface(p.Name); got == want {
			return p, true
		}
	}
	return InterfaceStatus{}, false
}

// LearnedOn counts the MAC addresses learned locally on a port.
func (s State) LearnedOn(name string) int {
	want, _ := CanonicalInterface(name)
	n := 0
	for _, m := range s.MACs {
		if m.RemoteVTEP != "" {
			continue
		}
		if got, _ := CanonicalInterface(m.Port); got == want {
			n++
		}
	}
	return n
}

// PortIndex snapshots interface status and local forwarding-table counts for repeated lookups.
type PortIndex struct {
	status    map[string]InterfaceStatus
	learned   map[string]int
	neighbors map[string]bool
	members   map[string]bool
}

// PortIndex builds a read-only lookup from the current observation.
func (s State) PortIndex() *PortIndex {
	idx := &PortIndex{
		status: make(map[string]InterfaceStatus, len(s.Interfaces)), learned: map[string]int{},
		neighbors: map[string]bool{}, members: map[string]bool{},
	}
	for _, p := range s.Interfaces {
		name, _ := CanonicalInterface(p.Name)
		if _, ok := idx.status[name]; !ok {
			idx.status[name] = p
		}
	}
	for _, m := range s.MACs {
		if m.RemoteVTEP == "" {
			name, _ := CanonicalInterface(m.Port)
			idx.learned[name]++
		}
	}
	for _, n := range s.LLDP {
		p, _ := CanonicalInterface(n.LocalPort)
		idx.neighbors[p] = true
	}
	for _, n := range s.Neighbors {
		p, _ := CanonicalInterface(n.LocalPort)
		idx.neighbors[p] = true
	}
	for _, pc := range s.PortChannels {
		for _, m := range pc.Members {
			p, _ := CanonicalInterface(m.Port)
			idx.members[p] = true
		}
	}
	return idx
}

// Port returns the first status row for the physical or logical interface.
func (idx *PortIndex) Port(port string) (InterfaceStatus, bool) {
	name, _ := CanonicalInterface(port)
	v, ok := idx.status[name]
	return v, ok
}

// LearnedOn returns the count of local MAC table rows for the interface.
func (idx *PortIndex) LearnedOn(port string) int {
	name, _ := CanonicalInterface(port)
	return idx.learned[name]
}

// KeepaliveEndpoints returns the configured vPC endpoints. A missing source
// can be inferred from the management address only for the management VRF.
func (s *Switch) KeepaliveEndpoints() (source, destination string) {
	if s == nil || s.Config == nil || s.Config.VPC == nil {
		return "", ""
	}
	v := s.Config.VPC
	source = v.KeepaliveSource
	if source == "" && (v.KeepaliveVRF == "" || v.KeepaliveVRF == "management") && s.Mgmt.IsValid() {
		source = s.Mgmt.String()
	}
	return endpointAddress(source), endpointAddress(v.KeepaliveDest)
}

func endpointAddress(text string) string {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
		return ""
	}
	return addr.Unmap().String()
}

// HasNeighbor reports whether a neighbor was observed on the local port.
func (idx *PortIndex) HasNeighbor(port string) bool {
	name, _ := CanonicalInterface(port)
	return idx.neighbors[name]
}

// Member reports whether the port belongs to a bundle in either observed table.
func (idx *PortIndex) Member(port string) bool {
	name, _ := CanonicalInterface(port)
	return idx.members[name] || idx.status[name].PortChannel != 0
}

// Disconnected reports a known physical absence of carrier, excluding administrative and fault conditions.
func (s InterfaceStatus) Disconnected() bool {
	if s.Up || !strings.EqualFold(s.Status, "down") {
		return false
	}
	switch strings.ToLower(s.Reason) {
	case "link not connected", "notconnect", "xcvr not inserted", "sfp not inserted":
		return true
	default:
		return false
	}
}

// Duplicate reports EVPN duplicate detection or permanently frozen learning.
func (r L2Route) Duplicate() bool {
	return strings.Contains(r.Flags, "Dup") || strings.Contains(r.Flags, "PF")
}

// RequiresPrefixes excludes down sessions and route reflectors from the
// leaf receiving-prefix check.
func (n BGPNeighbor) RequiresPrefixes(role fabric.Role) bool {
	return n.Established && role != fabric.RoleSpine
}
