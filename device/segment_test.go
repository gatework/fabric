package device_test

import (
	"testing"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

func TestHasSegmentsAndJoinedOwnership(t *testing.T) {
	t.Parallel()
	plain := device.Config{VLANs: map[fabric.VLAN]device.VLAN{1: {}}, VRFs: map[string]device.VRF{"default": {}}}
	if plain.HasSegments() || len(plain.Segments()) != 0 {
		t.Fatal("unmapped VLAN and VRF counted")
	}
	for _, cfg := range []device.Config{
		{NVE: &device.NVE{Members: map[fabric.VNI]device.NVEMember{7: {}}}},
		{EVPN: map[fabric.VNI]device.EVPNVNI{7: {}}},
		{VLANs: map[fabric.VLAN]device.VLAN{8: {VNI: 7}}},
		{VRFs: map[string]device.VRF{"red": {VNI: 7}}},
	} {
		if !cfg.HasSegments() || len(cfg.Segments()) != 1 {
			t.Fatal("lost segment", cfg)
		}
	}
	cfg := device.Config{VLANs: map[fabric.VLAN]device.VLAN{}, VRFs: map[string]device.VRF{"red": {VNI: 7}, "blue": {VNI: 7}}, EVPN: map[fabric.VNI]device.EVPNVNI{7: {}}}
	for n := 1; n <= 128; n++ {
		cfg.VLANs[fabric.VLAN(n)] = device.VLAN{VNI: fabric.VNI(n)}
	}
	cfg.VLANs[129] = device.VLAN{VNI: 7}
	joined := cfg.Segments()
	if len(joined) != 128 || joined[6].VNI != 7 || joined[6].EVPN == nil || len(joined[6].VRFs) != 2 || len(joined[6].VLANs) != 2 || joined[6].VLANs[1] != 129 {
		t.Fatal("conflicting owners lost during slice growth")
	}
}
