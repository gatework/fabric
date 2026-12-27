package fabric

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"
)

// MigrateIntent converts a schema 1 document to schema 2 without modifying
// the source. An explicit empty scope needs a human placement decision.
func MigrateIntent(body []byte) (*Intent, error) {
	in, err := decodeDocument(body)
	if err != nil {
		return nil, err
	}
	v := validator{}
	if v.nulls(in) {
		return nil, &ValidationError{Problems: v.problems}
	}
	if in.Schema != 1 {
		return nil, fmt.Errorf("%w: migration requires schema 1", ErrIntent)
	}
	// Distinguish an omitted key from an explicit null. Reject aliases and
	// merge keys rather than guessing the provenance of an old membership.
	var root yaml.Node
	if err := yaml.Unmarshal(body, &root); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIntent, err)
	}
	if !simpleDocument(&root) {
		return nil, fmt.Errorf("%w: expand aliases, merges and null values before migration", ErrIntent)
	}
	for _, r := range in.Regions {
		for _, n := range r.Networks {
			if n.Placement != "" || n.Switches != nil && len(n.Switches) == 0 {
				return nil, fmt.Errorf("%w: %s vlan %s needs explicit placement review", ErrIntent, r.Name, n.VLAN)
			}
			n.Placement = PlaceAll
			if len(n.Switches) > 0 {
				n.Placement = PlaceSelected
			}
		}
		if err := migrateTenants(r); err != nil {
			return nil, err
		}
	}
	in.Schema = IntentSchema
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return in, nil
}

func migrateTenants(r *Region) error {
	for _, t := range r.Tenants {
		if t.Placement != "" || t.Switches != nil {
			return fmt.Errorf("%w: %s tenant %s already has placement", ErrIntent, r.Name, t.Name)
		}
		// Materialize the old derived union once. Removing a tenant's last
		// network can no longer extend routing to previously unrelated leaves.
		if !slices.ContainsFunc(r.Networks, func(n *Network) bool { return n.Tenant == t.Name }) {
			t.Placement = PlaceAll
			continue
		}
		for _, s := range r.VTEPs() {
			if s.Role == RoleBorder || slices.ContainsFunc(r.Networks, func(n *Network) bool { return n.Tenant == t.Name && r.Carries(n, s) }) {
				t.Switches = append(t.Switches, s.Name)
			}
		}
		t.Placement = PlaceSelected
		if len(t.Switches) == 0 {
			t.Placement = PlaceNone
		}
	}
	return nil
}

func simpleDocument(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.ShortTag() == "!!merge" || n.ShortTag() == "!!null" {
		return false
	}
	for _, child := range n.Content {
		if !simpleDocument(child) {
			return false
		}
	}
	return true
}
