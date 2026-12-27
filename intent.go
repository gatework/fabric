package fabric

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// IntentSchema is the version of the intent document this package reads.
const IntentSchema = 2

// Intent is the desired state of every managed fabric.
type Intent struct {
	Schema  int       `yaml:"schema" json:"schema"`
	Regions []*Region `yaml:"regions" json:"regions"`
}

// Region is one site and the single fabric it runs.
type Region struct {
	Name      string    `yaml:"name" json:"name"`
	Fabric    Settings  `yaml:"fabric,omitempty" json:"fabric,omitzero"`
	Numbering Numbering `yaml:"numbering,omitempty" json:"numbering,omitzero"`
	// Underlay, when declared, makes the routed underlay and the overlay
	// control plane (loopbacks, links, OSPF, BGP, NVE, vPC domains)
	// managed. Without it only services are managed.
	Underlay *Underlay  `yaml:"underlay,omitempty" json:"underlay,omitempty"`
	Switches []*Switch  `yaml:"switches" json:"switches"`
	VPCPairs []*VPCPair `yaml:"vpc_pairs,omitempty" json:"vpc_pairs,omitempty"`
	Links    []*Link    `yaml:"links,omitempty" json:"links,omitempty"`
	Tenants  []*Tenant  `yaml:"tenants,omitempty" json:"tenants,omitempty"`
	Networks []*Network `yaml:"networks,omitempty" json:"networks,omitempty"`
	// PortProfiles name reusable host-port settings.
	PortProfiles []*PortProfile `yaml:"port_profiles,omitempty" json:"port_profiles,omitempty"`
	// Attachments are the host connections the intent manages. Ports not
	// listed are left as they are.
	Attachments []*Attachment `yaml:"attachments,omitempty" json:"attachments,omitempty"`
}

// Settings are the fabric-wide overlay parameters of a region.
type Settings struct {
	ASN               ASN         `yaml:"asn,omitempty" json:"asn,omitempty"`
	AnycastGatewayMAC MAC         `yaml:"anycast_gateway_mac,omitempty" json:"anycast_gateway_mac,omitempty"`
	Replication       Replication `yaml:"replication,omitempty" json:"replication"`
	// SVIMTU is the MTU of tenant SVIs; zero leaves it unmanaged.
	SVIMTU int `yaml:"svi_mtu,omitempty" json:"svi_mtu,omitempty"`
	// SuppressARP enables ARP suppression on every L2 VNI of the region.
	SuppressARP bool `yaml:"suppress_arp,omitempty" json:"suppress_arp,omitempty"`
}

// Numbering derives identifiers the intent leaves out.
type Numbering struct {
	// L2VNIBase derives a network VNI as L2VNIBase + VLAN when the network
	// declares no VNI. Zero disables derivation.
	L2VNIBase VNI `yaml:"l2vni_base,omitempty" json:"l2vni_base,omitempty"`
}

// Switch is one managed Nexus switch.
type Switch struct {
	Labels map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	Name   string            `yaml:"name" json:"name"`
	// Aliases are additional running hostnames accepted at this management address.
	Aliases []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Mgmt    Addr     `yaml:"mgmt" json:"mgmt"`
	Role    Role     `yaml:"role" json:"role"`
	Model   string   `yaml:"model,omitempty" json:"model,omitempty"`
	// RouterID is the loopback0 address: OSPF and BGP router-id and BGP
	// update source. Required when the region manages its underlay.
	RouterID Addr `yaml:"router_id,omitempty" json:"router_id,omitzero"`
	// VTEP is the loopback1 primary address, the NVE source of a VTEP.
	VTEP Addr `yaml:"vtep,omitempty" json:"vtep,omitzero"`
}

// MatchesHostname reports whether an observed hostname identifies this inventory switch.
func (s *Switch) MatchesHostname(name string) bool {
	return name != "" && (strings.EqualFold(s.Name, name) || slices.ContainsFunc(s.Aliases, func(alias string) bool { return strings.EqualFold(alias, name) }))
}

// Placement is explicit so that removing the last selected member can
// never expand a service to the whole region.
type Placement string

// Placement modes cover all, selected or no VTEPs in a region.
const (
	PlaceAll      Placement = "all"
	PlaceSelected Placement = "selected"
	PlaceNone     Placement = "none"
)

func (p Placement) includes(names []string, s *Switch) bool {
	return s != nil && s.Role.VTEP() && (p == PlaceAll && len(names) == 0 || p == PlaceSelected && slices.Contains(names, s.Name))
}

// Tenant is a routed VRF stretched over the VTEPs of a region.
type Tenant struct {
	Placement Placement `yaml:"placement" json:"placement"`
	Switches  []string  `yaml:"switches,omitempty" json:"switches,omitempty"`
	Name      string    `yaml:"name" json:"name"`
	L3VNI     VNI       `yaml:"l3vni" json:"l3vni"`
	// VLAN is the core VLAN that carries the L3VNI.
	VLAN VLAN `yaml:"vlan" json:"vlan"`
}

// Network is an L2 segment: a VLAN mapped to an L2VNI, optionally routed by
// an anycast gateway in a tenant.
type Network struct {
	Name   string `yaml:"name,omitempty" json:"name,omitempty"`
	VLAN   VLAN   `yaml:"vlan" json:"vlan"`
	VNI    VNI    `yaml:"vni,omitempty" json:"vni,omitempty"`
	Tenant string `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	// Gateway is the anycast gateway address and prefix; unset means an
	// L2-only network.
	Gateway   Prefix    `yaml:"gateway,omitempty" json:"gateway,omitzero"`
	ACLIn     string    `yaml:"acl_in,omitempty" json:"acl_in,omitempty"`
	Placement Placement `yaml:"placement" json:"placement"`
	Switches  []string  `yaml:"switches,omitempty" json:"switches,omitempty"`
}

// DecodeIntent strictly decodes a YAML intent document and validates it.
// Unknown fields are rejected.
func DecodeIntent(body []byte) (*Intent, error) {
	in, err := decodeDocument(body)
	if err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return in, nil
}

func decodeDocument(body []byte) (*Intent, error) {
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	var in Intent
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("fabric: decode intent: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: expected exactly one YAML document", ErrInvalid)
	}
	return &in, nil
}

// Clone returns a deep copy.
func (in *Intent) Clone() (*Intent, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("fabric: clone: %w", err)
	}
	var out Intent
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("fabric: clone: %w", err)
	}
	return &out, nil
}

// EncodeIntent renders the intent as YAML.
func EncodeIntent(in *Intent) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(in); err != nil {
		return nil, fmt.Errorf("fabric: encode intent: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("fabric: encode intent: %w", err)
	}
	return buf.Bytes(), nil
}

// Region returns the named region.
func (in *Intent) Region(name string) (*Region, bool) {
	for _, r := range in.Regions {
		if r.Name == name {
			return r, true
		}
	}
	return nil, false
}

// Locate returns the switch and its region.
func (in *Intent) Locate(name string) (*Region, *Switch, bool) {
	for _, r := range in.Regions {
		if s, ok := r.Switch(name); ok {
			return r, s, true
		}
	}
	return nil, nil, false
}

// Switch returns the named switch of the region.
func (r *Region) Switch(name string) (*Switch, bool) {
	for _, s := range r.Switches {
		if s.Name == name {
			return s, true
		}
	}
	return nil, false
}

// Peer returns the vPC peer of the named switch.
func (r *Region) Peer(name string) (string, bool) {
	if p, ok := r.Pair(name); ok {
		return p.Other(name), true
	}
	return "", false
}

// Pair returns the vPC pair the named switch belongs to.
func (r *Region) Pair(name string) (*VPCPair, bool) {
	for _, p := range r.VPCPairs {
		if p.Has(name) {
			return p, true
		}
	}
	return nil, false
}

// LinksOf returns the fabric links that end on the named switch, with
// that switch's end first.
func (r *Region) LinksOf(name string) []LinkView {
	var out []LinkView
	for _, l := range r.Links {
		switch name {
		case l.A.Switch:
			out = append(out, LinkView{Local: l.A, Remote: l.B})
		case l.B.Switch:
			out = append(out, LinkView{Local: l.B, Remote: l.A})
		}
	}
	return out
}

// Profile returns the named port profile.
func (r *Region) Profile(name string) (*PortProfile, bool) {
	for _, p := range r.PortProfiles {
		if p.Name == name {
			return p, true
		}
	}
	return nil, false
}

// Tenant returns the named tenant of the region.
func (r *Region) Tenant(name string) (*Tenant, bool) {
	for _, t := range r.Tenants {
		if t.Name == name {
			return t, true
		}
	}
	return nil, false
}

// Network returns the network on vlan.
func (r *Region) Network(vlan VLAN) (*Network, bool) {
	for _, n := range r.Networks {
		if n.VLAN == vlan {
			return n, true
		}
	}
	return nil, false
}

// VTEPs returns the leaf and border switches in declaration order.
func (r *Region) VTEPs() []*Switch {
	var out []*Switch
	for _, s := range r.Switches {
		if s.Role.VTEP() {
			out = append(out, s)
		}
	}
	return out
}

// ByRole returns the switches with role in declaration order.
func (r *Region) ByRole(role Role) []*Switch {
	var out []*Switch
	for _, s := range r.Switches {
		if s.Role == role {
			out = append(out, s)
		}
	}
	return out
}

// VNIOf returns the network's declared VNI or the one the numbering derives.
func (r *Region) VNIOf(n *Network) (VNI, bool) {
	if n.VNI != 0 {
		return n.VNI, true
	}
	if r.Numbering.L2VNIBase == 0 {
		return 0, false
	}
	v := r.Numbering.L2VNIBase + VNI(n.VLAN)
	return v, v.Valid()
}

// Carries reports whether the network is present on the switch.
func (r *Region) Carries(n *Network, s *Switch) bool {
	return n.Placement.includes(n.Switches, s)
}

// Hosts reports whether the tenant is explicitly placed on the switch.
func (r *Region) Hosts(t *Tenant, s *Switch) bool {
	return t.Placement.includes(t.Switches, s)
}

// IsolatedVRFs requires two independently declared routing domains.
func (r *Region) IsolatedVRFs(a, b string) bool {
	if a == "" || b == "" || strings.EqualFold(a, b) {
		return false
	}
	x, xok := r.Tenant(a)
	y, yok := r.Tenant(b)
	return xok && yok && x.L3VNI.Valid() && y.L3VNI.Valid() && x.L3VNI != y.L3VNI
}

// CoreVLAN reports whether this switch uses id for a tenant's L3VNI.
func (r *Region) CoreVLAN(sw *Switch, id VLAN) bool {
	return slices.ContainsFunc(r.Tenants, func(t *Tenant) bool { return t.VLAN == id && r.Hosts(t, sw) })
}

// Problem is one violated invariant of an intent.
type Problem struct {
	// Path locates the offending object, for example "regions[dc1].networks[100]".
	Path   string
	Detail string
}

func (p Problem) String() string { return p.Path + ": " + p.Detail }

// ValidationError lists every problem found in an intent.
type ValidationError struct {
	Problems []Problem
}

func (e *ValidationError) Error() string {
	if len(e.Problems) == 1 {
		return "fabric: invalid intent: " + e.Problems[0].String()
	}
	return fmt.Sprintf("fabric: invalid intent: %d problems, first: %s", len(e.Problems), e.Problems[0])
}

// ErrIntent is matched by every ValidationError.
var ErrIntent = errors.New("fabric: invalid intent")

// Is makes errors.Is(err, ErrIntent) true.
func (e *ValidationError) Is(target error) bool { return target == ErrIntent }
