package plan

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/gatework/fabric/device"
)

// Delta returns only the operations that moving from the before to the
// after desired state requires: operations the before state would also
// plan (drift that predates the change) are left out. An object that both
// drifted and is changed keeps its full operation.
//
// The result is proven like a full plan: after it, only operations the
// before state already planned may remain, and nothing else changes.
func Delta(before, after *Desired, cfg *device.Config, opt Options) ([]Op, error) {
	if before == nil {
		return nil, fmt.Errorf("%w: previous desired state required", ErrPrerequisite)
	}
	if err := after.ValidateTarget(cfg); err != nil {
		return nil, err
	}
	if err := checkRetirements(before, after, cfg); err != nil {
		return nil, err
	}
	pre := make(map[Ref]Op)
	for _, op := range Diff(before, cfg, opt) {
		pre[op.Ref()] = op
	}
	var ops []Op
	for _, op := range Diff(after, cfg, opt) {
		if !reflect.DeepEqual(pre[op.Ref()], op) {
			ops = append(ops, op)
		}
	}
	if len(ops) == 0 {
		return nil, nil
	}
	sim, err := Simulate(cfg, ops)
	if err != nil {
		return nil, err
	}
	if err := after.ValidateTarget(sim); err != nil {
		return nil, err
	}
	var extra []string
	for _, op := range Diff(after, sim, opt) {
		if !reflect.DeepEqual(pre[op.Ref()], op) {
			extra = append(extra, op.Ref().String())
		}
	}
	if len(extra) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotConverged, strings.Join(extra, ", "))
	}
	return ops, Untouched(cfg, sim, ops)
}
