package review

import (
	"net/netip"
	"strings"

	netdevice "github.com/gatework/netops/device"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/vendors/nxos"
)

func eligible(sw *device.Switch) bool {
	return sw != nil && sw.Role == fabric.RoleLeaf && sw.Configured() &&
		plan.Fingerprint(sw.Config).Valid() && matchesIdentity(sw.Config, sw.Name, sw.Mgmt)
}

// Inventory is authoritative for management addresses not shown by the
// switch. An observed management address must agree with the inventory.
func matchesIdentity(cfg *device.Config, name string, mgmt netip.Addr) bool {
	if cfg == nil || name == "" || !strings.EqualFold(cfg.Hostname, name) || !mgmt.IsGlobalUnicast() {
		return false
	}
	observed := false
	for _, port := range cfg.Interfaces {
		if port.Kind != device.KindMgmt {
			continue
		}
		for _, addr := range port.Addresses {
			observed = true
			if addr.Addr().Unmap() == mgmt.Unmap() {
				return true
			}
		}
	}
	return !observed
}

func (s source) allows(target netdevice.Device) bool {
	return target.Validate() == nil && target.Platform == nxos.Platform && target.Name != "" &&
		target.Mgmt.IsGlobalUnicast() && target.Mgmt.Unmap() != s.Mgmt.Unmap() &&
		!strings.EqualFold(target.Name, s.Hostname) && target.ID != s.ID
}
