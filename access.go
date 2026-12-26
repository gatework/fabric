package fabric

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// AttachmentKind is how a host connects.
type AttachmentKind uint8

// Attachment kinds.
const (
	// AttachPort is one switch port.
	AttachPort AttachmentKind = iota
	// AttachPortChannel is an LACP bundle on one switch.
	AttachPortChannel
	// AttachVPC is an LACP bundle across both members of a vPC pair.
	AttachVPC
)

// String returns "port", "port-channel" or "vpc".
func (k AttachmentKind) String() string {
	switch k {
	case AttachPortChannel:
		return "port-channel"
	case AttachVPC:
		return "vpc"
	case AttachPort:
		return "port"
	default:
		return "port"
	}
}

// MarshalText formats the kind.
func (k AttachmentKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText parses the kind.
func (k *AttachmentKind) UnmarshalText(text []byte) error {
	switch string(text) {
	case "port", "":
		*k = AttachPort
	case "port-channel":
		*k = AttachPortChannel
	case "vpc":
		*k = AttachVPC
	default:
		return fmt.Errorf("%w: attachment kind %q", ErrInvalid, text)
	}
	return nil
}

// PortProfile is a reusable set of host-port settings, the fabric's
// equivalent of a wireless SSID profile.
type PortProfile struct {
	Name     string   `yaml:"name" json:"name"`
	Mode     PortMode `yaml:"mode" json:"mode"`
	Networks []VLAN   `yaml:"networks,omitempty" json:"networks,omitempty"`
	MTU      int      `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	// Edge marks host ports for spanning-tree port type edge (trunk).
	Edge bool `yaml:"edge,omitempty" json:"edge,omitempty"`
}

// Attachment is one host connection and the networks it carries.
type Attachment struct {
	Kind AttachmentKind `yaml:"kind,omitempty" json:"kind"`
	// Switch is the switch of a port or port-channel attachment, and the
	// first member of a vPC attachment.
	Switch string `yaml:"switch" json:"switch"`
	// Interface is the port of a port attachment.
	Interface string `yaml:"interface,omitempty" json:"interface,omitempty"`
	// PortChannel is the bundle number; a vPC uses it as the vPC number.
	PortChannel int `yaml:"port_channel,omitempty" json:"port_channel,omitempty"`
	// Members lists bundle member ports per switch.
	Members     map[string][]string `yaml:"members,omitempty" json:"members,omitempty"`
	Profile     string              `yaml:"profile,omitempty" json:"profile,omitempty"`
	Description string              `yaml:"description,omitempty" json:"description,omitempty"`
	// Mode, Networks, MTU and Edge override the profile.
	Mode     *PortMode `yaml:"mode,omitempty" json:"mode,omitempty"`
	Networks []VLAN    `yaml:"networks,omitempty" json:"networks,omitempty"`
	MTU      *int      `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	Edge     *bool     `yaml:"edge,omitempty" json:"edge,omitempty"`
	// Access records a resolved server wiring assignment.
	Access *AccessPolicy `yaml:"access,omitempty" json:"access,omitempty"`
}

// AccessPolicy describes the logical connection separately from its physical
// members. Its VLANs must exist on every participating switch unless the
// reviewed assignment includes their placement. A finite trunk list is authoritative.
type AccessPolicy struct {
	Server             string                       `yaml:"server,omitempty" json:"server,omitempty"`
	Link               string                       `yaml:"link,omitempty" json:"link,omitempty"`
	Plane              string                       `yaml:"plane,omitempty" json:"plane,omitempty"`
	NICs               map[string]map[string]string `yaml:"nics,omitempty" json:"nics,omitempty"`
	NativeVLAN         VLAN                         `yaml:"native_vlan,omitempty" json:"native_vlan,omitempty"`
	AllVLANs           bool                         `yaml:"all_vlans,omitempty" json:"all_vlans,omitempty"`
	STP                string                       `yaml:"stp,omitempty" json:"stp,omitempty"`
	MemberSTP          string                       `yaml:"member_stp,omitempty" json:"member_stp,omitempty"`
	ChannelMode        string                       `yaml:"channel_mode,omitempty" json:"channel_mode,omitempty"`
	MemberDescriptions map[string]map[string]string `yaml:"member_descriptions,omitempty" json:"member_descriptions,omitempty"`
	ExpectedMACs       map[string]map[string]string `yaml:"expected_macs,omitempty" json:"expected_macs,omitempty"`
	ExpectedNeighbors  map[string]map[string]string `yaml:"expected_neighbors,omitempty" json:"expected_neighbors,omitempty"`
}

// CanonicalPort returns the common interface name for Ethernet and port-channel
// attachments. Other interface names are returned unchanged.
func CanonicalPort(name string) string {
	name = strings.TrimSpace(name)
	for _, p := range [...]struct{ prefix, full string }{{"Ethernet", "Ethernet"}, {"Eth", "Ethernet"}, {"port-channel", "port-channel"}, {"Po", "port-channel"}} {
		if len(name) <= len(p.prefix) || !strings.EqualFold(name[:len(p.prefix)], p.prefix) {
			continue
		}
		suffix := strings.TrimSpace(name[len(p.prefix):])
		if suffix != "" && suffix[0] >= '0' && suffix[0] <= '9' {
			if strings.HasPrefix(name, p.full) && len(name) == len(p.full)+len(suffix) {
				return name
			}
			return p.full + suffix
		}
	}
	return name
}

// ExpectedEndpoint returns the expected MAC and neighbor for the member under any accepted interface spelling.
func (p AccessPolicy) ExpectedEndpoint(sw, port string) (mac, neighbor string) {
	return portSetting(p.ExpectedMACs[sw], port), portSetting(p.ExpectedNeighbors[sw], port)
}

// MemberDescription returns the member's description under any accepted interface spelling.
func (p AccessPolicy) MemberDescription(sw, port string) string {
	return portSetting(p.MemberDescriptions[sw], port)
}

func portSetting(values map[string]string, port string) string {
	if value, ok := values[port]; ok {
		return value
	}
	want := CanonicalPort(port)
	for name, value := range values {
		if CanonicalPort(name) == want {
			return value
		}
	}
	return ""
}

// PortSpec is the effective configuration of an attachment.
type PortSpec struct {
	Mode        PortMode
	Networks    []VLAN
	MTU         int
	Edge        bool
	Description string
}

// Spec resolves the attachment against its profile; explicit fields win.
func (r *Region) Spec(a *Attachment) PortSpec {
	spec := PortSpec{Description: a.Description}
	if p, ok := r.Profile(a.Profile); ok {
		spec.Mode, spec.Networks, spec.MTU, spec.Edge = p.Mode, p.Networks, p.MTU, p.Edge
	}
	if a.Mode != nil {
		spec.Mode = *a.Mode
	}
	if a.Networks != nil {
		spec.Networks = a.Networks
	}
	if a.MTU != nil {
		spec.MTU = *a.MTU
	}
	if a.Edge != nil {
		spec.Edge = *a.Edge
	}
	spec.Networks = slices.Clone(spec.Networks)
	return spec
}

// Switches returns the switches an attachment touches, in order.
func (a *Attachment) Switches() []string {
	if a.Kind == AttachVPC {
		return slices.Sorted(maps.Keys(a.Members))
	}
	return []string{a.Switch}
}

// Ports returns the interfaces the attachment occupies on a switch: the
// port, or the bundle members and the port-channel.
func (a *Attachment) Ports(sw string) []string {
	switch a.Kind {
	case AttachPort:
		if sw == a.Switch {
			return []string{a.Interface}
		}
		return nil
	case AttachPortChannel, AttachVPC:
		members, ok := a.Members[sw]
		if !ok {
			return nil
		}
		return append(slices.Clone(members), PortChannelName(a.PortChannel))
	default:
		return nil
	}
}

// PortChannelName returns the interface name of bundle n.
func PortChannelName(n int) string { return fmt.Sprintf("port-channel%d", n) }

// Key identifies the attachment for messages.
func (a *Attachment) Key() string {
	if a.Kind == AttachPort {
		return a.Switch + " " + a.Interface
	}
	return fmt.Sprintf("%s %s@%s", a.Kind, PortChannelName(a.PortChannel), strings.Join(a.Switches(), "+"))
}
