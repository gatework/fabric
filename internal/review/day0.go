package review

import (
	"fmt"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/provision"
	"github.com/gatework/fabric/vendors/nxos"
)

// Day0 renders a verified bootstrap configuration for a managed switch.
func Day0(in *fabric.Intent, name string) (string, error) {
	if in == nil {
		return "", ErrNoIntent
	}
	r, s, ok := in.Locate(name)
	if !ok {
		return "", fmt.Errorf("%w: 意图中没有交换机 %s", provision.ErrNotFound, name)
	}
	if r.Underlay == nil {
		return "", fmt.Errorf("%w: 区域 %s 未纳管 underlay，无法生成 day-0 配置", provision.ErrUnderlay, r.Name)
	}
	return nxos.Day0(plan.Compile(r, s))
}
