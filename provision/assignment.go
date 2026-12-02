package provision

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/gatework/netops/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/numbering"
)

// AssignmentSheet groups all the server links to validate and plan together.
type AssignmentSheet struct {
	Links []AccessLink `yaml:"links" json:"links"`
}

// AccessLink describes a single physical port or one logical bundle. VLANs is a
// comma-separated list of numbers and ranges. A bundle's members share its mode.
type AccessLink struct {
	// Source locates a worksheet row in human-readable validation errors.
	Source      string         `yaml:"-" json:"-"`
	ID          string         `yaml:"id" json:"id"`
	Server      string         `yaml:"server" json:"server"`
	Plane       string         `yaml:"plane" json:"plane"`
	Kind        string         `yaml:"kind" json:"kind"`
	Mode        string         `yaml:"mode" json:"mode"`
	VLANs       string         `yaml:"vlans" json:"vlans"`
	NativeVLAN  int            `yaml:"native_vlan,omitempty" json:"native_vlan,omitempty"`
	AllVLANs    bool           `yaml:"all_vlans,omitempty" json:"all_vlans,omitempty"`
	ConfirmAll  bool           `yaml:"confirm_all,omitempty" json:"confirm_all,omitempty"`
	MTU         int            `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	STP         string         `yaml:"stp,omitempty" json:"stp,omitempty"`
	MemberSTP   string         `yaml:"member_stp,omitempty" json:"member_stp,omitempty"`
	ChannelMode string         `yaml:"channel_mode,omitempty" json:"channel_mode,omitempty"`
	Description string         `yaml:"description,omitempty" json:"description,omitempty"`
	PortChannel int            `yaml:"port_channel,omitempty" json:"port_channel,omitempty"`
	Issues      []string       `yaml:"issues,omitempty" json:"issues,omitempty"`
	Members     []AccessMember `yaml:"members" json:"members"`
}

// AccessMember identifies one cable and any connected endpoint the operator
// explicitly expects to take over. Port may be "auto" on a named switch.
type AccessMember struct {
	// Source locates a worksheet row in human-readable validation errors.
	Source           string `yaml:"-" json:"-"`
	Switch           string `yaml:"switch" json:"switch"`
	Port             string `yaml:"port" json:"port"`
	NIC              string `yaml:"nic,omitempty" json:"nic,omitempty"`
	ExpectedMAC      string `yaml:"expected_mac,omitempty" json:"expected_mac,omitempty"`
	ExpectedNeighbor string `yaml:"expected_neighbor,omitempty" json:"expected_neighbor,omitempty"`
	Description      string `yaml:"description,omitempty" json:"description,omitempty"`
}

type jack struct{ sw, port string }

// Apply resolves the entire sheet on a private intent. Explicit requests are
// reserved before automatic selection so a later row's named port stays free.
func (s AssignmentSheet) Apply(in *fabric.Intent, obs *Observation) (Result, error) {
	if len(s.Links) == 0 {
		return Result{}, fmt.Errorf("%w: assignment has no links", fabric.ErrInvalid)
	}
	if obs == nil {
		return Result{}, fmt.Errorf("%w: port assignment needs target switch observations", ErrNotFound)
	}
	work := *in
	work.Regions = slices.Clone(in.Regions)
	for i, r := range work.Regions {
		copyRegion := *r
		copyRegion.Attachments = slices.Clone(r.Attachments)
		work.Regions[i] = &copyRegion
	}
	b := newBatch(s.Links, obs.inventory(in))
	var res Result
	var failures []error
	regions := map[string]bool{}
	for i, link := range s.Links {
		r, a, resolved, err := b.resolve(&work, link)
		if err != nil {
			where := link.Source
			if where == "" {
				where = fmt.Sprintf("links[%d]", i+1)
			}
			failures = append(failures, fmt.Errorf("%s %s %s: %w", where, link.Server, link.ID, err))
			continue
		}
		r.Attachments = append(r.Attachments, a)
		regions[r.Name] = true
		res.Wiring = append(res.Wiring, resolved)
		res.affect(a.Switches()...)
		res.change(a.Key(), "分配 %s：%s %s", a.Key(), resolved.Mode, resolved.VLANs)
		if a.Kind != fabric.AttachPort && link.PortChannel == 0 {
			res.allocate("port-channel", a.PortChannel)
		}
	}
	if err := errors.Join(failures...); err != nil {
		return Result{}, err
	}
	if err := work.Validate(); err != nil {
		return Result{}, fmt.Errorf("%w: %w", fabric.ErrInvalid, err)
	}
	in.Regions = work.Regions
	res.Region = strings.Join(slices.Sorted(maps.Keys(regions)), ",")
	return res, nil
}

type assignmentBatch struct {
	obs *Observation
	// reserved contains every explicitly requested interface (including Po).
	reserved map[jack]bool
}

func newBatch(links []AccessLink, obs *Observation) assignmentBatch {
	b := assignmentBatch{obs: obs, reserved: map[jack]bool{}}
	for _, l := range links {
		for _, m := range l.Members {
			if m.Port != "auto" {
				port, _ := device.CanonicalInterface(m.Port)
				b.reserved[jack{m.Switch, port}] = true
			}
			if l.PortChannel > 0 {
				b.reserved[jack{m.Switch, fabric.PortChannelName(l.PortChannel)}] = true
			}
		}
	}
	return b
}

func (b assignmentBatch) resolve(in *fabric.Intent, l AccessLink) (*fabric.Region, *fabric.Attachment, AccessLink, error) {
	a, err := l.attachment()
	if err != nil {
		return nil, nil, l, err
	}
	if err := checkServer(in, l); err != nil {
		return nil, nil, l, err
	}
	r, _, err := regionOf(in, l.Members[0].Switch)
	if err != nil {
		return nil, nil, l, err
	}
	l.Members = slices.Clone(l.Members)
	q := AssignPort{Kind: a.Kind, Switch: l.Members[0].Switch, Members: map[string][]string{}, Adopt: true}
	if err := b.cables(r, &l, &q); err != nil {
		return nil, nil, l, err
	}
	switches := slices.Sorted(maps.Keys(q.Members))
	if err := b.checkNetworks(switches, a.Networks, a.Access.NativeVLAN); err != nil {
		return nil, nil, l, err
	}
	if a.Kind == fabric.AttachVPC {
		if err := VerifyAccessPair(r, b.obs, switches[0]); err != nil {
			return nil, nil, l, err
		}
	}
	if a.Kind != fabric.AttachPort {
		q.PortChannel, err = b.bundleNumber(r, switches, l.PortChannel)
		if err != nil {
			return nil, nil, l, err
		}
	}
	a.Switch, a.PortChannel = q.Switch, q.PortChannel
	if err := q.ports(r, b.obs, a, &Result{}); err != nil {
		return nil, nil, l, err
	}
	l.PortChannel, l.Mode, l.Kind = a.PortChannel, a.Mode.String(), a.Kind.String()
	for _, m := range l.Members {
		setPortValue(a.Access.ExpectedMACs, m.Switch, m.Port, m.ExpectedMAC)
		setPortValue(a.Access.ExpectedNeighbors, m.Switch, m.Port, m.ExpectedNeighbor)
		setPortValue(a.Access.NICs, m.Switch, m.Port, m.NIC)
		setPortValue(a.Access.MemberDescriptions, m.Switch, m.Port, m.Description)
	}
	if a.Kind == fabric.AttachPort && l.Members[0].Description != "" {
		a.Description = l.Members[0].Description
	}
	return r, a, l, nil
}

func (b assignmentBatch) cables(r *fabric.Region, l *AccessLink, q *AssignPort) error {
	chosen := map[jack]bool{}
	for n, m := range l.Members {
		port, err := b.cable(r, m, chosen)
		if err != nil {
			if m.Source != "" {
				return fmt.Errorf("%s: %w", m.Source, err)
			}
			return err
		}
		chosen[jack{m.Switch, port}] = true
		l.Members[n].Port = port
		q.Members[m.Switch] = append(q.Members[m.Switch], port)
		q.Interface = port
	}
	return nil
}

func (b assignmentBatch) cable(r *fabric.Region, m AccessMember, chosen map[jack]bool) (string, error) {
	sw, err := observedTarget(r, b.obs, m.Switch)
	if err != nil {
		return "", err
	}
	return b.resolvePort(r, sw, m, chosen)
}

func observedTarget(r *fabric.Region, obs *Observation, name string) (*device.Switch, error) {
	intent, ok := r.Switch(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s is outside region %s", ErrConflict, name, r.Name)
	}
	if obs == nil || obs.byMgmt[intent.Mgmt.Addr] == nil {
		return nil, fmt.Errorf("%w: %s needs complete configuration evidence at its management address", ErrNotFound, name)
	}
	sw := obs.byMgmt[intent.Mgmt.Addr]
	if sw.Name != name {
		return nil, fmt.Errorf("%w: %s does not identify the observed switch", ErrConflict, name)
	}
	return sw, nil
}

func checkServer(in *fabric.Intent, l AccessLink) error {
	nics := map[string]bool{}
	for _, m := range l.Members {
		if m.NIC == "" {
			continue
		}
		if nics[m.NIC] {
			return fmt.Errorf("%w: NIC %s is used twice in link %s", ErrConflict, m.NIC, l.ID)
		}
		nics[m.NIC] = true
	}
	if l.Server == "" {
		return nil
	}
	for _, r := range in.Regions {
		for _, a := range r.Attachments {
			if err := checkServerLink(a, l, nics); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkServerLink(a *fabric.Attachment, l AccessLink, nics map[string]bool) error {
	p := a.Access
	if p == nil || p.Server != l.Server {
		return nil
	}
	if p.Link == l.ID && l.ID != "" {
		return fmt.Errorf("%w: %s %s already assigned to %s", ErrInUse, l.Server, l.ID, a.Key())
	}
	for _, ports := range p.NICs {
		for _, nic := range ports {
			if nics[nic] {
				return fmt.Errorf("%w: %s NIC %s is assigned to %s", ErrInUse, l.Server, nic, a.Key())
			}
		}
	}
	return nil
}

func setPortValue(dst map[string]map[string]string, sw, port, value string) {
	if value == "" {
		return
	}
	if dst[sw] == nil {
		dst[sw] = map[string]string{}
	}
	dst[sw][port] = value
}

func (b assignmentBatch) checkNetworks(switches []string, vlans []fabric.VLAN, native fabric.VLAN) error {
	var failures []error
	for _, name := range switches {
		cfg := b.obs.byName[name].Config
		for _, vlan := range append(slices.Clone(vlans), native) {
			if vlan != 0 {
				if v, ok := cfg.VLANs[vlan]; !ok || v.Unavailable() {
					failures = append(failures, fmt.Errorf("%w: VLAN %s on %s", ErrNotFound, vlan, name))
				}
			}
		}
	}
	return errors.Join(failures...)
}

// VerifyAccessPair requires complete configuration from the two registered
// peers and verifies both domain and peer-link identity before a vPC change.
func VerifyAccessPair(r *fabric.Region, obs *Observation, first string) error {
	pair, ok := r.Pair(first)
	if !ok {
		return fmt.Errorf("%w: %s has no declared vPC pair", ErrConflict, first)
	}
	for _, name := range pair.Names() {
		target, err := observedTarget(r, obs, name)
		if err != nil {
			return err
		}
		cfg := target.Config
		d := cfg.VPC
		if d == nil || d.ID != pair.Domain {
			return fmt.Errorf("%w: %s lacks configured vPC domain %d", ErrConflict, name, pair.Domain)
		}
		me, them := pair.Member(name)
		self, _ := r.Switch(me.Switch)
		peer, _ := r.Switch(them.Switch)
		if d.KeepaliveDest != peerAddress(them.Keepalive, peer.Mgmt) ||
			(d.KeepaliveSource != "" && d.KeepaliveSource != peerAddress(me.Keepalive, self.Mgmt)) {
			return fmt.Errorf("%w: %s vPC keepalive does not identify %s", ErrConflict, name, peer.Name)
		}
		if pair.PeerLink == fabric.PeerLinkVirtual {
			if d.VirtualPeerLink != peerAddress(them.PeerLinkSource, peer.RouterID) ||
				(d.VirtualPeerLinkSource != "" && d.VirtualPeerLinkSource != peerAddress(me.PeerLinkSource, self.RouterID)) {
				return fmt.Errorf("%w: %s virtual peer-link does not identify %s", ErrConflict, name, peer.Name)
			}
		} else if !cfg.Interfaces[fabric.PortChannelName(pair.PortChannel)].PeerLink || d.VirtualPeerLink != "" {
			return fmt.Errorf("%w: %s lacks the declared physical peer-link", ErrConflict, name)
		}
	}
	return nil
}

func peerAddress(override, fallback fabric.Addr) string {
	if override.IsValid() {
		return override.String()
	}
	return fallback.String()
}

func (b assignmentBatch) bundleNumber(r *fabric.Region, names []string, requested int) (int, error) {
	used := usedPortChannels(r, b.obs, names)
	pool := portChannelPool(r)
	if requested > 0 {
		n := uint16(requested) // previously checked by AccessLink.attachment
		if used.Contains(n) || !pool.Contains(n) {
			return 0, fmt.Errorf("%w: port-channel %d unavailable on %s", ErrInUse, requested, strings.Join(names, ","))
		}
		return requested, nil
	}
	for key := range b.reserved {
		if n := portNumber(key.port); n > 0 && n <= 4096 && slices.Contains(names, key.sw) {
			used.Add(uint16(n), uint16(n))
		}
	}
	n, err := numbering.Lowest(pool, used)
	return int(n), err
}

func (l AccessLink) attachment() (*fabric.Attachment, error) {
	if len(l.Issues) != 0 {
		return nil, fmt.Errorf("%w: resolve template issues: %s", ErrConflict, strings.Join(l.Issues, ", "))
	}
	if len(l.Members) == 0 || l.NativeVLAN < 0 || l.NativeVLAN > int(fabric.MaxVLAN) || l.MTU < 0 || l.MTU > 65535 ||
		l.PortChannel < 0 || l.PortChannel > 4096 {
		return nil, fmt.Errorf("%w: missing members or invalid VLAN, MTU or port-channel", fabric.ErrInvalid)
	}
	if err := validText(l.ID, l.Server, l.Description); err != nil {
		return nil, err
	}
	a := &fabric.Attachment{MTU: l.MTU, Description: l.Description, Access: &fabric.AccessPolicy{
		Server: l.Server, Link: l.ID, Plane: l.Plane, STP: l.STP, MemberSTP: l.MemberSTP, ChannelMode: l.ChannelMode,
		NativeVLAN: fabric.VLAN(l.NativeVLAN), AllVLANs: l.AllVLANs, NICs: map[string]map[string]string{}, MemberDescriptions: map[string]map[string]string{},
		ExpectedMACs: map[string]map[string]string{}, ExpectedNeighbors: map[string]map[string]string{},
	}}
	if err := a.Mode.UnmarshalText([]byte(l.Mode)); err != nil {
		return nil, err
	}
	if err := l.shape(a); err != nil {
		return nil, err
	}
	nets, err := set.Parse[uint16](l.VLANs)
	if err != nil {
		return nil, fmt.Errorf("%w: VLANs %q: %w", fabric.ErrInvalid, l.VLANs, err)
	}
	for span := range nets.All() {
		if !fabric.VLAN(span.Min).Valid() || !fabric.VLAN(span.Max).Valid() {
			return nil, fmt.Errorf("%w: VLAN range %d-%d", fabric.ErrInvalid, span.Min, span.Max)
		}
		for n := span.Min; n <= span.Max; n++ {
			a.Networks = append(a.Networks, fabric.VLAN(n))
		}
	}
	switch {
	case l.AllVLANs && (!l.ConfirmAll || a.Mode != fabric.PortTrunk || len(a.Networks) != 0):
		return nil, fmt.Errorf("%w: all VLANs require a trunk, explicit confirmation and no VLAN list", fabric.ErrInvalid)
	case l.ConfirmAll && !l.AllVLANs:
		return nil, fmt.Errorf("%w: confirm_all requires all_vlans", fabric.ErrInvalid)
	case !l.AllVLANs && len(a.Networks) == 0:
		return nil, fmt.Errorf("%w: empty VLAN list", fabric.ErrInvalid)
	case a.Mode == fabric.PortAccess && (len(a.Networks) != 1 || l.NativeVLAN != 0):
		return nil, fmt.Errorf("%w: access requires one VLAN and no native VLAN", fabric.ErrInvalid)
	}
	mapped, err := a.Access.PlaneVLANs(a.Networks)
	if err != nil {
		return nil, err
	}
	if l.AllVLANs {
		a.Networks = mapped
	}
	return a, nil
}

func (l AccessLink) shape(a *fabric.Attachment) error {
	sw := map[string]int{}
	for _, m := range l.Members {
		if err := m.validate(); err != nil {
			if m.Source != "" {
				return fmt.Errorf("%s: %w", m.Source, err)
			}
			return err
		}
		sw[m.Switch]++
	}
	kind := l.Kind
	if kind == "" {
		switch {
		case len(sw) > 1:
			kind = "vpc"
		case len(l.Members) > 1 || l.PortChannel != 0:
			kind = "port-channel"
		default:
			kind = "port"
		}
	}
	if err := a.Kind.UnmarshalText([]byte(kind)); err != nil {
		return err
	}
	if a.Kind == fabric.AttachVPC && (len(sw) != 2 || 2*sw[l.Members[0].Switch] != len(l.Members)) {
		return fmt.Errorf("%w: vPC needs equal member counts on two switches", fabric.ErrInvalid)
	}
	if a.Kind == fabric.AttachPortChannel && len(sw) != 1 {
		return fmt.Errorf("%w: a local bundle must be on one switch", fabric.ErrInvalid)
	}
	if a.Kind == fabric.AttachPort && (len(l.Members) != 1 || l.PortChannel != 0 || l.MemberSTP != "" || l.ChannelMode != "") {
		return fmt.Errorf("%w: a single port needs one cable and no bundle settings", fabric.ErrInvalid)
	}
	return nil
}

func (m AccessMember) validate() error {
	if err := validText(m.Switch, m.Port, m.NIC, m.Description, m.ExpectedNeighbor, m.ExpectedMAC); err != nil {
		return err
	}
	if m.Switch == "" || m.Port == "" {
		return fmt.Errorf("%w: each member needs a switch and a port (or auto)", fabric.ErrInvalid)
	}
	if m.Port != "auto" {
		name, kind := device.CanonicalInterface(m.Port)
		if kind != device.KindEthernet || !physicalPort(name) {
			return fmt.Errorf("%w: physical Ethernet port or auto expected, got %q", fabric.ErrInvalid, m.Port)
		}
	}
	if m.ExpectedMAC != "" {
		_, err := fabric.ParseMAC(m.ExpectedMAC)
		return err
	}
	return nil
}

func validText(fields ...string) error {
	for _, s := range fields {
		if strings.Contains(s, ";") || strings.IndexFunc(s, unicode.IsControl) != -1 {
			return fmt.Errorf("%w: port assignment text must be single-line and cannot contain a command separator", fabric.ErrInvalid)
		}
	}
	return nil
}
