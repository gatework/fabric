package plan

import (
	"maps"
	"slices"

	"github.com/gatework/fabric/device"
)

// copyOp takes ownership of both halves of a supported, nonempty operation.
// Unknown operations (including typed nil pointers) cannot enter a changeset.
func copyOp(op Op) (Op, bool) {
	switch o := op.(type) {
	case FeatureOp:
		return o, o.Name != ""
	case SettingOp:
		return o, o.Setting.Valid() && o.Have != o.Want
	case NTPServerOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, (o.Have != nil || o.Want != nil) && (o.Have == nil || o.Have.Address == o.Address) && (o.Want == nil || o.Want.Address == o.Address)
	case LogServerOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, (o.Have != nil || o.Want != nil) && (o.Have == nil || o.Have.Address == o.Address) && (o.Want == nil || o.Want.Address == o.Address)
	case VRFOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.Have != nil || o.Want != nil
	case VLANOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.VLAN.Valid() && (o.Have != nil || o.Want != nil)
	case EVPNOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.VNI.Valid() && (o.Have != nil || o.Want != nil)
	case NVEMemberOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.VNI.Valid() && o.NVE != "" && (o.Have != nil || o.Want != nil)
	case SVIOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.VLAN.Valid() && (o.Have != nil || o.Want != nil)
	case BGPVRFOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.ASN != 0 && (o.Have != nil || o.Want != nil)
	case PortOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.Have != nil || o.Want != nil
	default:
		return copyUnderlayOp(op)
	}
}

func copyUnderlayOp(op Op) (Op, bool) {
	switch o := op.(type) {
	case InterfaceOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.Have != nil || o.Want != nil
	case OSPFOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.Have != nil || o.Want != nil
	case BGPOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, (o.Have != nil || o.Want != nil) && (o.Have == nil || o.Have.ASN != 0) && (o.Want == nil || o.Want.ASN != 0)
	case BGPPeerOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, o.ASN != 0 && (o.Have != nil || o.Want != nil)
	case NVEOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, (o.Have != nil || o.Want != nil) && (o.Have == nil || o.Have.Name != "") && (o.Want == nil || o.Want.Name != "")
	case VPCDomainOp:
		o.Have, o.Want = copyPair(o.Have, o.Want)
		return o, (o.Have != nil || o.Want != nil) && (o.Have == nil || o.Have.ID > 0) && (o.Want == nil || o.Want.ID > 0)
	case ResetOp:
		o.Saved = o.Saved.Clone()
		return o, o.Interface == o.Saved.Name
	default:
		return nil, false
	}
}

func copyPair[T any](have, want *T) (*T, *T) {
	return copyState(have), copyState(want)
}

func copyState[T any](state *T) *T {
	if state == nil {
		return nil
	}
	out := new(*state)
	switch v := any(out).(type) {
	case *device.VRF:
		*v = v.Clone()
	case *device.EVPNVNI:
		v.RouteTargets = slices.Clone(v.RouteTargets)
	case *device.BGPVRF:
		*v = v.Clone()
	case *device.BGPPeer:
		v.Families = slices.Clone(v.Families)
	case *device.OSPF:
		v.Redistribute = maps.Clone(v.Redistribute)
	case *Port:
		if v.Allowed != nil {
			v.Allowed = new(*v.Allowed)
		}
	}
	return out
}
