package nxos_test

import (
	"errors"
	"testing"

	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func TestRenderRejectsMalformedOperationAndControlText(t *testing.T) {
	t.Parallel()
	for _, op := range []plan.Op{
		plan.NVEMemberOp{NVE: "nve1", VNI: 10100},
		plan.BGPOp{},
		plan.PortOp{Interface: "Ethernet1/1", Want: &plan.Port{Description: "db\nsecond line"}},
		plan.PortOp{Interface: "Ethernet1/1", Want: &plan.Port{Description: "db; extra command"}},
	} {
		if text, err := nxos.RenderConfig([]plan.Op{op}); !errors.Is(err, nxos.ErrUnrenderable) || text != "" {
			t.Errorf("invalid %T produced commands: %v", op, err)
		}
	}
}
