package baseline

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
)

// Schema is the version of the profile document.
const Schema = 1

// Profile is a layered baseline.
type Profile struct {
	Schema  int                      `yaml:"schema" json:"schema"`
	Default Expectation              `yaml:"default" json:"default"`
	Roles   map[string]Expectation   `yaml:"roles,omitempty" json:"roles,omitempty"`
	Regions map[string]RegionProfile `yaml:"regions,omitempty" json:"regions,omitempty"`
}

// RegionProfile overrides the defaults for one region.
type RegionProfile struct {
	Expectation `yaml:",inline" json:",inline"`
	Roles       map[string]Expectation `yaml:"roles,omitempty" json:"roles,omitempty"`
}

// List distinguishes inheritance (nil) from a layer that explicitly clears
// its parent's list. YAML omitempty calls IsZero before checking its length.
type List[T any] []T

// IsZero reports whether a layer inherits this list.
func (l List[T]) IsZero() bool { return l == nil }

// Expectation is what a switch must look like. An absent field is not
// managed; a setting listed with an empty value must be off or unset.
type Expectation struct {
	Features          List[string]              `yaml:"features,omitempty" json:"features,omitzero"`
	ForbiddenFeatures List[string]              `yaml:"forbidden_features,omitempty" json:"forbidden_features,omitzero"`
	Settings          map[device.Setting]string `yaml:"settings,omitempty" json:"settings,omitempty"`
	NTPServers        List[device.NTPServer]    `yaml:"ntp_servers,omitempty" json:"ntp_servers,omitzero"`
	LogServers        List[device.LogServer]    `yaml:"logging_servers,omitempty" json:"logging_servers,omitzero"`
	// ExclusiveServers makes the server lists complete: other servers
	// are deviations and remediation removes them.
	ExclusiveServers *bool `yaml:"exclusive_servers,omitempty" json:"exclusive_servers,omitempty"`
}

// Decode strictly decodes a YAML profile and validates its settings.
func Decode(body []byte) (*Profile, error) {
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("baseline: decode: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: expected exactly one YAML document", fabric.ErrInvalid)
	}
	if p.Schema != Schema {
		return nil, fmt.Errorf("baseline: unsupported schema %d", p.Schema)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Encode renders the profile as YAML.
func Encode(p *Profile) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(p); err != nil {
		return nil, fmt.Errorf("baseline: encode: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("baseline: encode: %w", err)
	}
	return buf.Bytes(), nil
}

// Resolve merges the layers that apply to a switch of role in region.
func (p *Profile) Resolve(region string, role fabric.Role) Expectation {
	out := Expectation{Settings: map[device.Setting]string{}}
	out = out.overlay(p.Default)
	out = out.overlay(p.Roles[role.String()])
	if r, ok := p.Regions[region]; ok {
		out = out.overlay(r.Expectation)
		out = out.overlay(r.Roles[role.String()])
	}
	return out
}

// Desired returns the expectation as plan state for a switch whose
// configuration is cfg. Settings on objects the switch lacks (a vPC option
// on a switch without vPC) are left out.
func (x Expectation) Desired(cfg *device.Config) *plan.Desired {
	d := plan.NewDesired()
	for _, f := range x.Features {
		d.Features[f] = true
	}
	for _, f := range x.ForbiddenFeatures {
		d.Features[f] = false
	}
	for s, v := range x.Settings {
		if cfg.Applicable(s) {
			d.Settings[s] = v
		}
	}
	for _, s := range x.NTPServers {
		d.NTPServers[s.Address] = s
	}
	for _, s := range x.LogServers {
		d.LogServers[s.Address] = s
	}
	d.ExclusiveServers = x.ExclusiveServers != nil && *x.ExclusiveServers
	return d
}

// ApplyTo overlays only the fields managed by a baseline. An explicit
// intent requirement cannot be disabled or replaced by a profile.
func (x Expectation) ApplyTo(d *plan.Desired, cfg *device.Config) error {
	if err := x.validate(); err != nil {
		return err
	}
	base := x.Desired(cfg)
	for _, feature := range slices.Sorted(maps.Keys(base.Features)) {
		if v, ok := d.Features[feature]; ok && v != base.Features[feature] {
			return fmt.Errorf("%w: baseline conflicts with required feature %q", plan.ErrUnsafe, feature)
		}
	}
	// Check even settings that are currently inapplicable: intent can
	// introduce their parent (for example a new vPC domain) in this plan.
	for _, key := range slices.Sorted(maps.Keys(x.Settings)) {
		if v, ok := d.Settings[key]; ok && v != x.Settings[key] {
			return fmt.Errorf("%w: baseline conflicts with required setting %q", plan.ErrUnsafe, key)
		}
	}
	maps.Copy(d.Features, base.Features)
	maps.Copy(d.Settings, base.Settings)
	maps.Copy(d.NTPServers, base.NTPServers)
	maps.Copy(d.LogServers, base.LogServers)
	d.ExclusiveServers = base.ExclusiveServers
	return nil
}

func (x Expectation) validate() error {
	seen := map[string]bool{}
	for _, list := range [][]string{x.Features, x.ForbiddenFeatures} {
		for _, name := range list {
			if name == "" || strings.Join(strings.Fields(name), " ") != name || name != strings.ToLower(name) || seen[name] {
				return fmt.Errorf("baseline: invalid, repeated or conflicting feature %q", name)
			}
			seen[name] = true
		}
	}
	for _, s := range slices.Sorted(maps.Keys(x.Settings)) {
		if !s.Valid() {
			return fmt.Errorf("baseline: unknown setting %q", s)
		}
	}
	seen = map[string]bool{}
	for _, server := range x.NTPServers {
		if strings.TrimSpace(server.Address) == "" || seen[server.Address] {
			return fmt.Errorf("baseline: missing or repeated NTP server address")
		}
		seen[server.Address] = true
	}
	clear(seen)
	for _, server := range x.LogServers {
		if strings.TrimSpace(server.Address) == "" || seen[server.Address] {
			return fmt.Errorf("baseline: missing or repeated logging server address")
		}
		seen[server.Address] = true
	}
	return nil
}

func (p *Profile) validate() error {
	if err := p.Default.validate(); err != nil {
		return fmt.Errorf("default: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(p.Roles)) {
		role, err := fabric.ParseRole(name)
		if err != nil || role.String() != name {
			return fmt.Errorf("baseline: invalid role %q", name)
		}
		if err := p.Default.overlay(p.Roles[name]).validate(); err != nil {
			return fmt.Errorf("roles.%s: %w", name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.Regions)) {
		r := p.Regions[name]
		for _, key := range slices.Sorted(maps.Keys(r.Roles)) {
			role, err := fabric.ParseRole(key)
			if err != nil || role.String() != key {
				return fmt.Errorf("baseline: invalid role %q in region %s", key, name)
			}
		}
		if err := r.validate(); err != nil {
			return fmt.Errorf("regions.%s: %w", name, err)
		}
		for _, role := range fabric.Roles() {
			if err := p.Resolve(name, role).validate(); err != nil {
				return fmt.Errorf("regions.%s.roles.%s: %w", name, role, err)
			}
		}
	}
	return nil
}

// overlay applies e on top of the receiver: settings merge key by key,
// lists given in e replace the receiver's.
func (x Expectation) overlay(e Expectation) Expectation {
	out := x
	out.Settings = maps.Clone(x.Settings)
	if out.Settings == nil {
		out.Settings = map[device.Setting]string{}
	}
	maps.Copy(out.Settings, e.Settings)
	if e.Features != nil {
		out.Features = slices.Clone(e.Features)
	}
	if e.ForbiddenFeatures != nil {
		out.ForbiddenFeatures = slices.Clone(e.ForbiddenFeatures)
	}
	if e.NTPServers != nil {
		out.NTPServers = slices.Clone(e.NTPServers)
	}
	if e.LogServers != nil {
		out.LogServers = slices.Clone(e.LogServers)
	}
	if e.ExclusiveServers != nil {
		v := *e.ExclusiveServers
		out.ExclusiveServers = &v
	}
	return out
}
