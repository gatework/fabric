package plan

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// ErrNotConverged means simulating a plan does not reach the desired state.
var ErrNotConverged = errors.New("plan: simulation does not reach the desired state")

// ErrCollateral means a readback changed objects outside the plan.
var ErrCollateral = errors.New("plan: objects outside the plan changed")

// Simulate applies ops in order to a copy of cfg.
func Simulate(cfg *device.Config, ops []Op) (*device.Config, error) {
	out := cfg.Clone()
	for _, op := range ops {
		if err := op.Apply(out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Converges proves ops: applied to cfg they leave nothing to change.
func Converges(d *Desired, cfg *device.Config, ops []Op, opt Options) error {
	if err := d.ValidateTarget(cfg); err != nil {
		return err
	}
	sim, err := Simulate(cfg, ops)
	if err != nil {
		return err
	}
	if err := d.ValidateTarget(sim); err != nil {
		return err
	}
	if rest := Diff(d, sim, opt); len(rest) > 0 {
		refs := make([]string, 0, len(rest))
		for _, op := range rest {
			refs = append(refs, op.Ref().String())
		}
		return fmt.Errorf("%w: %s", ErrNotConverged, strings.Join(refs, ", "))
	}
	return Untouched(cfg, sim, ops)
}

// Untouched reports objects other than the operations' targets that
// differ between before and after.
func Untouched(before, after *device.Config, ops []Op) error {
	a, b := mask(before, ops), mask(after, ops)
	if reflect.DeepEqual(a, b) {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrCollateral, firstDifference(a, b))
}

// mask removes every object an operation targets, so that two
// configurations compare equal when only those objects differ.
func mask(cfg *device.Config, ops []Op) *device.Config {
	m := cfg.Clone()
	m.Fingerprint = ""
	// "vlan 1,10-20" summary lines change with any VLAN; VLAN objects
	// themselves are compared individually.
	for _, op := range ops {
		ref := op.Ref()
		switch ref.Kind {
		case KindFeature:
			delete(m.Features, ref.Key)
		case KindSetting:
			m.Set(device.Setting(ref.Key), "")
		case KindNTPServer:
			_ = NTPServerOp{Address: ref.Key}.Apply(m)
		case KindLogServer:
			_ = LogServerOp{Address: ref.Key}.Apply(m)
		case KindVRF:
			delete(m.VRFs, ref.Key)
		case KindVLAN:
			if v, err := fabric.ParseVLAN(ref.Key); err == nil {
				delete(m.VLANs, v)
			}
		case KindEVPN:
			if v, err := fabric.ParseVNI(ref.Key); err == nil {
				delete(m.EVPN, v)
			}
		case KindNVEMember:
			if v, err := fabric.ParseVNI(ref.Key); err == nil && m.NVE != nil {
				delete(m.NVE.Members, v)
			}
		case KindSVI:
			maskSVI(m, op)
		case KindBGPVRF:
			if m.BGP != nil {
				delete(m.BGP.VRFs, ref.Key)
			}
		case KindPort, KindPortChannel, KindInterface:
			maskInterface(m, op)
		case KindInterfaceRst:
			delete(m.Interfaces, ref.Key)
		case KindOSPF:
			delete(m.OSPF, ref.Key)
		case KindBGPTemplate, KindBGPNeighbor:
			if m.BGP != nil {
				if ref.Kind == KindBGPTemplate {
					delete(m.BGP.Templates, ref.Key)
				} else {
					delete(m.BGP.Neighbors, ref.Key)
				}
			}
		case KindBGP, KindNVE, KindVPCDomain:
			// Mask parent processes after all of their planned children.
		}
	}
	for _, op := range ops {
		maskProcess(m, op)
	}
	return m
}

// Mask exactly the projection checked by Holds. A port operation must
// preserve its L3 attributes and a routed update must preserve unrelated
// settings (including VRF, descriptions, ACLs and additional addresses).
func maskInterface(m *device.Config, op Op) {
	name := op.Ref().Key
	i, ok := m.Interfaces[name]
	if !ok {
		return
	}
	i.Admin, i.MTU, i.Layer2, i.Routed = device.AdminDefault, 0, false, false
	if op.Ref().Kind == KindInterface {
		i.OSPF = nil
		if len(i.Addresses) <= 1 {
			i.Addresses = nil
		} else {
			i.Addresses = i.Addresses[1:]
		}
		if len(i.Secondary) <= 1 {
			i.Secondary = nil
		} else {
			i.Secondary = i.Secondary[1:]
		}
	} else {
		i.Description, i.STPPortType, i.ChannelMode = "", "", ""
		i.Mode, i.ModeSet, i.AllowedSet, i.PeerLink = 0, false, false, false
		i.AccessVLAN, i.NativeVLAN, i.TrunkAllowed = 0, 0, nil
		i.ChannelGroup, i.VPC = 0, 0
	}
	if reflect.DeepEqual(i, device.Interface{Name: i.Name, Kind: i.Kind}) {
		delete(m.Interfaces, name)
	} else {
		m.Interfaces[name] = i
	}
}

func maskSVI(m *device.Config, op Op) {
	name := "Vlan" + op.Ref().Key
	if op.Action() != ActionUpdate {
		delete(m.Interfaces, name)
		return
	}
	// Updates own only the managed SVI fields. In particular,
	// never mask a lost secondary address or DHCP relay.
	if i, ok := m.Interfaces[name]; ok {
		i.Admin, i.MTU, i.VRF = device.AdminDefault, 0, ""
		i.Anycast, i.IPForward, i.ACLIn = false, false, ""
		if len(i.Addresses) > 0 {
			i.Addresses = i.Addresses[1:]
			if len(i.Addresses) == 0 {
				i.Addresses = nil
			}
		}
		m.Interfaces[name] = i
	}
}

// firstDifference names the first top-level field that differs, for a
// diagnostic that carries no configuration values.
func firstDifference(a, b *device.Config) string {
	va, vb := reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
	for i := range va.NumField() {
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			return va.Type().Field(i).Name
		}
	}
	return "unknown"
}

// maskProcess preserves settings and children outside a base operation, even
// when that operation creates or deletes the owning process.
func maskProcess(m *device.Config, op Op) {
	switch o := op.(type) {
	case BGPOp:
		b := m.BGP
		if b == nil {
			return
		}
		b.RouterID = ""
		if o.Have == nil || o.Want == nil {
			// Map allocation does not represent any configured children.
			if !b.LogNeighborChanges && !b.RetainRouteTargetAll && !b.AdvertisePIP && b.MaximumPathsIBGP == 0 &&
				len(b.Templates)+len(b.Neighbors)+len(b.VRFs) == 0 {
				m.BGP = nil
			}
		}
	case NVEOp:
		n := m.NVE
		if n == nil {
			return
		}
		n.Name, n.Shutdown, n.SourceInterface, n.HostReachabilityBGP = "", false, "", false
		if o.Have == nil || o.Want == nil {
			if n.Description == "" && !n.AdvertiseVirtualRMAC && !n.GlobalSuppressARP &&
				!n.GlobalIngressBGP && n.GlobalMcastGroup == "" && len(n.Members) == 0 {
				m.NVE = nil
			}
		}
	case VPCDomainOp:
		d := m.VPC
		if d == nil {
			return
		}
		d.ID, d.KeepaliveDest, d.KeepaliveSource, d.KeepaliveVRF = 0, "", "", ""
		d.VirtualPeerLink, d.VirtualPeerLinkSource, d.VirtualPeerLinkDSCP = "", "", 0
		if (o.Have == nil || o.Want == nil) && *d == (device.VPCDomain{}) {
			m.VPC = nil
		}
	}
}
