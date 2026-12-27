package review

import (
	"strings"

	netdevice "github.com/gatework/netops/v2/device"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func eligible(sw *device.Switch) bool {
	return sw != nil && sw.Role == fabric.RoleLeaf && sw.Configured() &&
		plan.Fingerprint(sw.Config).Valid() && sw.Config.MatchesIdentity(sw.Name, sw.Mgmt)
}

func (s source) allows(target netdevice.Device) bool {
	return target.Validate() == nil && target.Platform == nxos.Platform && target.Name != "" &&
		target.Mgmt.IsGlobalUnicast() && target.Mgmt.Unmap() != s.Mgmt.Unmap() &&
		!strings.EqualFold(target.Name, s.Hostname) && target.ID != s.ID
}
