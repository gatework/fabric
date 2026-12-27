package provision

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// AssignmentSheet groups all the server links to validate and plan together.
type AssignmentSheet struct {
	ExtendNetworks bool         `yaml:"-" json:"-"`
	Links          []AccessLink `yaml:"links" json:"links"`
}

// AccessLink describes a single physical port or one logical bundle. VLANs is a
// comma-separated list of numbers and ranges. A bundle's members share its mode.
type AccessLink struct {
	Profile string `yaml:"profile,omitempty" json:"profile,omitempty"`
	Edge    *bool  `yaml:"edge,omitempty" json:"edge,omitempty"`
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
		copyRegion.Networks = slices.Clone(r.Networks)
		for j, n := range r.Networks {
			network := *n
			network.Switches = slices.Clone(n.Switches)
			copyRegion.Networks[j] = &network
		}
		work.Regions[i] = &copyRegion
	}
	b := newBatch(in, s.Links, obs.inventory(in))
	var res Result
	var failures []error
	regions := map[string]bool{}
	for i, link := range s.Links {
		r, a, resolved, err := b.resolve(&work, link)
		if err == nil {
			err = b.placeNetworks(r, a, &res, s.ExtendNetworks)
		}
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
	a := &fabric.Attachment{Mode: new(fabric.PortMode), Description: l.Description, Access: &fabric.AccessPolicy{
		Server: l.Server, Link: l.ID, Plane: l.Plane, STP: l.STP, MemberSTP: l.MemberSTP, ChannelMode: l.ChannelMode,
		NativeVLAN: fabric.VLAN(l.NativeVLAN), AllVLANs: l.AllVLANs, NICs: map[string]map[string]string{}, MemberDescriptions: map[string]map[string]string{},
		ExpectedMACs: map[string]map[string]string{}, ExpectedNeighbors: map[string]map[string]string{},
	}}
	if l.MTU != 0 {
		a.MTU = new(l.MTU)
	}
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
	case l.AllVLANs && (!l.ConfirmAll || *a.Mode != fabric.PortTrunk || len(a.Networks) != 0):
		return nil, fmt.Errorf("%w: all VLANs require a trunk, explicit confirmation and no VLAN list", fabric.ErrInvalid)
	case l.ConfirmAll && !l.AllVLANs:
		return nil, fmt.Errorf("%w: confirm_all requires all_vlans", fabric.ErrInvalid)
	case !l.AllVLANs && len(a.Networks) == 0:
		return nil, fmt.Errorf("%w: empty VLAN list", fabric.ErrInvalid)
	case *a.Mode == fabric.PortAccess && (len(a.Networks) != 1 || l.NativeVLAN != 0):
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
