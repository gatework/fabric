package rollout

import (
	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/evidence"
)

// HealthDimensions selects the operational tables compared by Gate. The
// vendor profile skips protocols whose absence the configuration proves.
func HealthDimensions(cfg *device.Config, links bool) []evidence.Dimension {
	dims := []evidence.Dimension{device.DimNVEPeers, device.DimNVEVNIs, device.DimBGP, device.DimOSPF, device.DimVPC}
	if links {
		dims = append(dims, device.DimInterfaces)
	}
	if cfg != nil {
		for _, intf := range cfg.Interfaces {
			if intf.Kind == device.KindPortChannel || intf.ChannelGroup > 0 {
				dims = append(dims, device.DimPortChannels)
				break
			}
		}
	}
	return dims
}
