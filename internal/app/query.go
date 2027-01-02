package app

import (
	"errors"
	"net/netip"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/endpoint"
	"github.com/gatework/netops/v2/evidence"
)

// LocationScope validates all selectors before any device access.
func LocationScope(target, region, vrf, vlan, vni string) (endpoint.Scope, error) {
	scope := endpoint.Scope{Region: region, VRF: vrf}
	if _, err := fabric.ParseMAC(target); err != nil {
		ip, err := netip.ParseAddr(target)
		if err != nil {
			return scope, err
		}
		if ip.Zone() != "" {
			return scope, errors.New("IP 不能包含接口区域")
		}
	}
	var err error
	if vlan != "" {
		if scope.VLAN, err = fabric.ParseVLAN(vlan); err != nil {
			return scope, err
		}
	}
	if vni != "" {
		scope.VNI, err = fabric.ParseVNI(vni)
	}
	return scope, err
}

// LocateDimensions includes live overlay and aggregation observations.
func LocateDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimMACs, device.DimL2Routes, device.DimMACIPs, device.DimNVEVNIs, device.DimPortChannels, device.DimVPC}
}

// CapacityDimensions includes occupancy and idle evidence.
func CapacityDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimInterfaces, device.DimMACs, device.DimNVEPeers, device.DimPortChannels, device.DimLLDP, device.DimCDP}
}

// MaintenanceDimensions includes both vPC legs and standby VNI bindings.
func MaintenanceDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimConfig, device.DimLLDP, device.DimCDP, device.DimInterfaces, device.DimOSPF, device.DimBGP, device.DimPortChannels, device.DimVPC, device.DimNVEVNIs, device.DimMACs, device.DimMACIPs}
}
