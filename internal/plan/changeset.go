package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/change"

	"github.com/gatework/fabric/device"
)

// ChangeKind is the netops change kind of a changeset.
const ChangeKind change.Kind = "fabric_changeset"

// ErrEmpty reports a changeset without operations.
var ErrEmpty = errors.New("plan: empty changeset")

// Renderer turns operations into device commands. The vendor package
// implements it; rollback is rendered from the inverted operations.
type Renderer interface {
	Render(ops []Op) ([]string, error)
}

// Changeset is the ordered operations for one switch, bound to a renderer.
// It implements change.Change and change.Preserving over *device.Config.
type Changeset struct {
	ops    []Op
	render Renderer
}

var (
	_ change.Change[*device.Config]     = (*Changeset)(nil)
	_ change.Preserving[*device.Config] = (*Changeset)(nil)
)

// NewChangeset binds ordered operations to a renderer.
func NewChangeset(ops []Op, r Renderer) (*Changeset, error) {
	if len(ops) == 0 {
		return nil, ErrEmpty
	}
	if r == nil || reflect.ValueOf(r).Kind() == reflect.Pointer && reflect.ValueOf(r).IsNil() {
		return nil, errors.New("plan: nil renderer")
	}
	owned := make([]Op, len(ops))
	for i, op := range ops {
		snapshot, ok := copyOp(op)
		if !ok {
			return nil, fmt.Errorf("%w: invalid operation at position %d", ErrUnsafe, i)
		}
		owned[i] = snapshot
	}
	cs := &Changeset{ops: Order(owned), render: r}
	if err := cs.Validate(); err != nil {
		return nil, err
	}
	return cs, nil
}

// Ops returns a copy of the operations in execution order.
func (c *Changeset) Ops() []Op {
	out := make([]Op, len(c.ops))
	for i, op := range c.ops {
		out[i], _ = copyOp(op)
	}
	return out
}

// Kind identifies changesets.
func (c *Changeset) Kind() change.Kind { return ChangeKind }

// Validate checks the changeset in isolation.
func (c *Changeset) Validate() error {
	if len(c.ops) == 0 {
		return ErrEmpty
	}
	seen := map[Ref]bool{}
	for _, op := range c.ops {
		if key := op.Ref().Key; strings.TrimSpace(key) == "" || strings.ContainsAny(key, "\r\n\x00;?") {
			return fmt.Errorf("%w: invalid %s identifier", ErrUnsafe, op.Ref().Kind)
		}
		if seen[op.Ref()] {
			return fmt.Errorf("plan: %s changed twice", op.Ref())
		}
		seen[op.Ref()] = true
	}
	return nil
}

// Render returns the commands and the rollback, which inverts every
// operation in reverse order.
func (c *Changeset) Render(*device.Config) (change.Script, error) {
	if err := c.Validate(); err != nil {
		return change.Script{}, err
	}
	cmds, err := c.render.Render(c.Ops())
	if err != nil {
		return change.Script{}, err
	}
	inv := make([]Op, 0, len(c.ops))
	for _, op := range slices.Backward(c.Ops()) {
		inv = append(inv, op.Invert())
	}
	rollback, err := c.render.Render(inv)
	if err != nil {
		return change.Script{}, err
	}
	return change.Script{Commands: change.Commands(cmds...), Rollback: change.Commands(rollback...)}, nil
}

// Eligible requires every target object to still be in its planned
// state. Operations are checked in order against the configuration the
// earlier operations leave, because later ones may depend on objects the
// earlier ones create.
func (c *Changeset) Eligible(cfg *device.Config) error {
	var errs []error
	sim := cfg.Clone()
	for _, op := range c.ops {
		if err := op.Current(sim); err != nil {
			errs = append(errs, err)
		}
		if err := op.Apply(sim); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Satisfied reports whether every target object shows its target state.
func (c *Changeset) Satisfied(cfg *device.Config) bool { return c.Unsatisfied(cfg) == nil }

// Unsatisfied explains which target objects do not show their target
// state, or returns nil.
func (c *Changeset) Unsatisfied(cfg *device.Config) error {
	var errs []error
	for _, op := range c.ops {
		if err := op.Holds(cfg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Preserved requires every other object to be unchanged.
func (c *Changeset) Preserved(before, after *device.Config) error {
	return Untouched(before, after, c.ops)
}

type wireOp struct {
	Kind Kind            `json:"kind"`
	Op   json.RawMessage `json:"op"`
}

// MarshalJSON encodes the operations with their kinds.
func (c *Changeset) MarshalJSON() ([]byte, error) {
	wire := make([]wireOp, 0, len(c.ops))
	for _, op := range c.ops {
		body, err := json.Marshal(op)
		if err != nil {
			return nil, fmt.Errorf("plan: encode %s: %w", op.Ref(), err)
		}
		wire = append(wire, wireOp{Kind: op.Ref().Kind, Op: body})
	}
	return json.Marshal(struct {
		Ops []wireOp `json:"ops"`
	}{wire})
}

// Decoder returns the netops change decoder that rebuilds changesets
// bound to r.
func Decoder(r Renderer) change.Decoder[*device.Config] {
	return change.Decoder[*device.Config]{Kind: ChangeKind, Decode: func(body []byte) (change.Change[*device.Config], error) {
		var wire struct {
			Ops []wireOp `json:"ops"`
		}
		if err := json.Unmarshal(body, &wire); err != nil {
			return nil, fmt.Errorf("plan: decode changeset: %w", err)
		}
		ops := make([]Op, 0, len(wire.Ops))
		for _, w := range wire.Ops {
			op, err := decodeOp(w)
			if err != nil {
				return nil, err
			}
			ops = append(ops, op)
		}
		cs, err := NewChangeset(ops, r)
		if err != nil {
			return nil, err
		}
		return cs, nil
	}}
}

func decodeOp(w wireOp) (Op, error) {
	var op Op
	var err error
	switch w.Kind {
	case KindFeature:
		op, err = decodeAs[FeatureOp](w.Op)
	case KindSetting:
		op, err = decodeAs[SettingOp](w.Op)
	case KindNTPServer:
		op, err = decodeAs[NTPServerOp](w.Op)
	case KindLogServer:
		op, err = decodeAs[LogServerOp](w.Op)
	case KindVRF:
		op, err = decodeAs[VRFOp](w.Op)
	case KindVLAN:
		op, err = decodeAs[VLANOp](w.Op)
	case KindEVPN:
		op, err = decodeAs[EVPNOp](w.Op)
	case KindNVEMember:
		op, err = decodeAs[NVEMemberOp](w.Op)
	case KindSVI:
		op, err = decodeAs[SVIOp](w.Op)
	case KindBGPVRF:
		op, err = decodeAs[BGPVRFOp](w.Op)
	case KindPort, KindPortChannel:
		op, err = decodeAs[PortOp](w.Op)
	case KindInterface:
		op, err = decodeAs[InterfaceOp](w.Op)
	case KindOSPF:
		op, err = decodeAs[OSPFOp](w.Op)
	case KindBGP:
		op, err = decodeAs[BGPOp](w.Op)
	case KindBGPTemplate, KindBGPNeighbor:
		op, err = decodeAs[BGPPeerOp](w.Op)
	case KindNVE:
		op, err = decodeAs[NVEOp](w.Op)
	case KindVPCDomain:
		op, err = decodeAs[VPCDomainOp](w.Op)
	case KindInterfaceRst:
		op, err = decodeAs[ResetOp](w.Op)
	default:
		return nil, fmt.Errorf("plan: unknown operation kind %q", w.Kind)
	}
	if err != nil {
		return nil, fmt.Errorf("plan: decode %s operation: %w", w.Kind, err)
	}
	if op.Ref().Kind != w.Kind {
		return nil, fmt.Errorf("%w: operation does not match kind %q", ErrUnsafe, w.Kind)
	}
	return op, nil
}

func decodeAs[T Op](body json.RawMessage) (Op, error) {
	var v T
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	return v, nil
}
