package observation

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/evidence"
)

// HealthDimensions returns the runtime tables required for a leaf repair.
// Record configuration first. Each remaining probe requires complete coverage.
func HealthDimensions(cfg *device.Config) []evidence.Dimension {
	dims := rollout.HealthDimensions(cfg, true)
	return slices.DeleteFunc(dims, func(dim evidence.Dimension) bool { return nxos.Absent(cfg, dim) })
}

// VerifyHealth checks the live preimage if after is nil. Otherwise it also
// compares the same switch's operational tables and checks that the target
// L2 VNI is up in the reviewed local VLAN. Either an error (insufficient or
// inconsistent evidence) or a nonempty loss list stops the change.
func VerifyHealth(before, after *device.Switch, vni fabric.VNI, vlan fabric.VLAN) ([]string, error) {
	if !vni.Valid() || !vlan.Valid() {
		return nil, errors.New("observation: invalid VNI or VLAN")
	}
	if err := checkHealthEvidence(before); err != nil {
		return nil, err
	}
	if before.Config.VPC != nil && !before.State.VPC.ReadyForAccess(before.Config.VPC.ID) {
		return nil, errors.New("observation: vPC domain not ready")
	}
	if after == nil {
		return []string{}, nil
	}
	if err := checkHealthEvidence(after); err != nil {
		return nil, err
	}
	if before.Mgmt != after.Mgmt || before.Region != after.Region || !strings.EqualFold(before.Name, after.Name) ||
		!slices.Equal(HealthDimensions(before.Config), HealthDimensions(after.Config)) {
		return nil, errors.New("observation: leaf or enabled protocols changed")
	}
	if before.Config.VPC != nil && (after.Config.VPC == nil || before.Config.VPC.ID != after.Config.VPC.ID) {
		return nil, errors.New("observation: vPC domain changed")
	}
	lost := rollout.Gate(rollout.HealthOf(before.State), rollout.HealthOf(after.State))
	if !activeSegment(after, vni, vlan) {
		lost = append(lost, fmt.Sprintf("VNI %s not active on VLAN %s", vni, vlan))
	}
	slices.Sort(lost)
	return lost, nil
}

func checkHealthEvidence(sw *device.Switch) error {
	if sw == nil || !sw.Configured() || sw.Config.NVE == nil || sw.Config.NVE.Shutdown ||
		sw.Role != fabric.RoleLeaf || sw.Region == "" || !sw.Config.MatchesIdentity(sw.Name, sw.Mgmt) {
		return errors.New("observation: missing leaf identity or complete overlay configuration")
	}
	for _, dim := range HealthDimensions(sw.Config) {
		if !sw.Has(dim) {
			return fmt.Errorf("observation: incomplete health dimension %s", dim)
		}
	}
	if v := sw.Config.VPC; v != nil && (sw.State.VPC == nil || sw.State.VPC.DomainID != v.ID) {
		return errors.New("observation: vPC domain mismatch")
	}
	return nil
}

func activeSegment(sw *device.Switch, vni fabric.VNI, vlan fabric.VLAN) bool {
	if sw.Config.VLANs[vlan].VNI != vni || !sw.Config.HostVLAN(vlan) || BridgeDomains(sw)[vlan].Conflict {
		return false
	}
	found := false
	for _, row := range sw.State.NVEVNIs {
		id, err := fabric.ParseVLAN(row.Domain)
		if row.VNI != vni && (row.Layer != "L2" || id != vlan) {
			continue
		}
		if found || !row.Up || row.Layer != "L2" || err != nil || id != vlan || row.VNI != vni {
			return false
		}
		found = true
	}
	return found
}
