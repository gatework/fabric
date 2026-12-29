package rollout

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/fabric/device"
)

// CheckRestore protects both the running services and the original checkpoint.
// Restoring a checkpoint can retire a server vPC introduced by the reviewed
// change. Only the member and consistency rows of that new attachment may
// disappear. Peer-link, VLAN and other losses remain subject to both gates.
func (d Transition) CheckRestore(before, after, checkpoint Health, restored *device.Config) []string {
	if before.HasVPC && before.VPCPeerOK && before.ActiveVLANsKnown() &&
		checkpoint.provesMembers(restored) && after.provesMembers(restored) {
		before.VPCChecks = slices.DeleteFunc(slices.Clone(before.VPCChecks), func(check string) bool {
			return memberCheck(check) && !slices.Contains(checkpoint.VPCChecks, check)
		})
	}
	return append(d.Check(before, after), Gate(checkpoint, after)...)
}

func memberCheck(check string) bool {
	return strings.HasPrefix(check, "member ") || strings.HasPrefix(check, "consistency ")
}

// Historical VPCPeerOK alone did not attest the member-to-port binding.
// Require the two independently recorded checks and active VLANs of every
// declared member, including when replaying a pre-upgrade checkpoint.
func (h Health) provesMembers(cfg *device.Config) bool {
	if !h.HasVPC || !h.VPCPeerOK || !h.ActiveVLANsKnown() ||
		cfg == nil || cfg.VPC == nil || cfg.VPC.ID <= 0 || cfg.Interfaces == nil {
		return false
	}
	required := map[string]bool{
		"configuration consistency": true, "per-VLAN consistency": true, "type-2 consistency": true,
	}
	for name, intf := range cfg.Interfaces {
		if intf.VPC == 0 {
			continue
		}
		port, kind := device.CanonicalInterface(name)
		if kind != device.KindPortChannel || intf.VPC < 0 || intf.Admin == device.AdminDown {
			return false
		}
		id := fmt.Sprintf("%d/%s", intf.VPC, port)
		key := "member " + id
		if _, ok := device.ActiveVLANs(h.VPCVLANs[key]); !ok || required[key] {
			return false
		}
		required[key], required["consistency "+id] = true, true
	}
	for _, check := range h.VPCChecks {
		if memberCheck(check) && !required[check] {
			return false
		}
		delete(required, check)
	}
	return len(required) == 0
}
