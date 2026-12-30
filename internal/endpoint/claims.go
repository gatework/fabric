package endpoint

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// IPConflict describes a duplicate address within one forwarding domain.
type IPConflict struct {
	Region string
	Kind   string
	Domain string
	IP     netip.Addr
	MACs   []fabric.MAC
}

func (c IPConflict) String() string {
	return fmt.Sprintf("%s %s %s 的 IP %s 被 %d 个 MAC 宣告：%s",
		c.Region, strings.ToUpper(c.Kind), c.Domain, c.IP, len(c.MACs), joinMACs(c.MACs))
}

// An SVI places the address in a routing domain. Without one prefer a
// fabric-wide VNI over the local VLAN, which can differ between leaves.
type scopedIP struct {
	segment segment
	ip      netip.Addr
}

// Many leaves advertise the same address and MAC. Keep that common case
// inline, allocating a set only when another MAC advertises the address.
type claimants struct {
	first  fabric.MAC
	others map[fabric.MAC]struct{}
}

type ipClaims map[scopedIP]claimants

func (d segment) addressDomain() segment {
	if d.vrf != "" {
		d.vlan, d.vni = 0, 0
	}
	return d
}

func (claims ipClaims) add(d segment, ip string, mac fabric.MAC) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return
	}
	d = d.addressDomain()
	if d.vrf == "" && d.vni == 0 && !d.vlan.Valid() {
		return
	}
	k := scopedIP{d, addr.Unmap()}
	group, ok := claims[k]
	switch {
	case !ok:
		claims[k] = claimants{first: mac}
	case group.first != mac:
		if group.others == nil {
			group.others = make(map[fabric.MAC]struct{})
			claims[k] = group
		}
		group.others[mac] = struct{}{}
	}
}

func (claims ipClaims) addRows(rows []Location) {
	for _, l := range rows {
		if l.IP != "" && !l.Conflict {
			claims.add(l.segment(), l.IP, l.MAC)
		}
	}
}

func (group claimants) conflict(k scopedIP) IPConflict {
	macs := make([]fabric.MAC, 1, len(group.others)+1)
	macs[0] = group.first
	for mac := range group.others {
		macs = append(macs, mac)
	}
	slices.Sort(macs)
	c := IPConflict{Region: k.segment.region, IP: k.ip, MACs: macs}
	switch {
	case k.segment.vrf != "":
		c.Kind, c.Domain = "vrf", k.segment.vrf
	case k.segment.vni != 0:
		c.Kind, c.Domain = "vni", k.segment.vni.String()
	default:
		c.Kind, c.Domain = "vlan", k.segment.vlan.String()
	}
	return c
}

func (claims ipClaims) conflicts() []IPConflict {
	var out []IPConflict
	for k, group := range claims {
		if len(group.others) == 0 {
			continue
		}
		out = append(out, group.conflict(k))
	}
	slices.SortFunc(out, func(a, b IPConflict) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Domain, b.Domain), a.IP.Compare(b.IP))
	})
	return out
}

// IPConflicts groups MAC-IP advertisements without building a placement index.
func IPConflicts(switches []*device.Switch) []IPConflict {
	claims := ipClaims{}
	domains := make(map[string]segment)
	for _, sw := range switches {
		// Domain resolution is constant for all advertisements of a VLAN
		// on one switch, but VLAN numbers can be reused on other switches.
		clear(domains)
		for _, e := range sw.State.MACIPs {
			d, ok := domains[e.Topology]
			if !ok {
				vlan, vni := vniOf(sw.Config, e.Topology)
				l := Location{Region: sw.Region, VLAN: vlan, VNI: vni}
				l.VRF = configuredVRF(sw, vlan)
				d = l.segment()
				domains[e.Topology] = d
			}
			claims.add(d, e.IP, e.MAC)
		}
	}
	return claims.conflicts()
}

// DuplicateIPs returns the legacy address summary. Domain-sensitive callers
// should use IPConflicts, which retains each conflict separately.
func DuplicateIPs(switches []*device.Switch) map[string][]fabric.MAC {
	return summarize(IPConflicts(switches))
}

// DuplicateIPs returns the legacy address summary for this index.
func (x *Index) DuplicateIPs() map[string][]fabric.MAC {
	claims := ipClaims{}
	for _, rows := range x.byMAC {
		claims.addRows(rows)
	}
	return summarize(claims.conflicts())
}

func summarize(conflicts []IPConflict) map[string][]fabric.MAC {
	out := map[string][]fabric.MAC{}
	for _, c := range conflicts {
		ip := c.IP.String()
		out[ip] = append(out[ip], c.MACs...)
	}
	for ip, macs := range out {
		slices.Sort(macs)
		out[ip] = slices.Compact(macs)
	}
	return out
}
