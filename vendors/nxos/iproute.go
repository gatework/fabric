package nxos

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/failure"
)

// Point queries cannot request "all" or use a prefix, modifier, or free-form
// command. A VRF is one identifier, never an unparsed command tail.
var (
	routeVRF      = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$`)
	ipRouteHeader = regexp.MustCompile(`^(\S+),\s*ubest/mbest:\s*([0-9]+)/[0-9]+(?:,.*)?$`)
	routeMetric   = regexp.MustCompile(`^\[([0-9]+)/([0-9]+)\]$`)
	routeLabel    = regexp.MustCompile(`^[a-zA-Z0-9_.:/-]{1,80}$`)
	errRoute      = errors.New("nxos: incomplete or inconsistent IPv4 route response")
)

// IPRouteCommand accepts only a single IPv4 address and a single VRF.
func IPRouteCommand(ip, vrf string) (string, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() || !routeVRF.MatchString(vrf) || strings.EqualFold(vrf, "all") {
		return "", errors.New("请指定单个 IPv4 地址和明确的 VRF 名称")
	}
	return "show ip route " + a.String() + " vrf " + vrf, nil
}

// ParseIPRoute validates the device-selected best match for the exact query.
// Absence requires an explicit negative response. Alternate and multicast
// paths cannot satisfy the unicast count.
func ParseIPRoute(text, ip, vrf string) (device.IPRoute, error) {
	if _, err := IPRouteCommand(ip, vrf); err != nil {
		return device.IPRoute{}, err
	}
	if len(text) > 256<<10 {
		return device.IPRoute{}, errRoute
	}
	dst, _ := netip.ParseAddr(ip)
	r := device.IPRoute{NextHops: []device.IPNextHop{}}
	header, miss := false, false
	count := 0
	seen := map[[3]string]bool{}
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
		case !header:
			if line != `IP Route Table for VRF "`+vrf+`"` {
				return device.IPRoute{}, errRoute
			}
			header = true
		case miss:
			return device.IPRoute{}, errRoute
		case line == "'*' denotes best ucast next-hop" || line == "'**' denotes best mcast next-hop" ||
			line == "'[x/y]' denotes [preference/metric]" || line == "'%<string>' in via output denotes VRF <string>":
		case line == "Route not found" && !r.Prefix.IsValid():
			miss = true
		case !r.Prefix.IsValid():
			m := ipRouteHeader.FindStringSubmatch(line)
			if m == nil {
				return device.IPRoute{}, errRoute
			}
			p, err := netip.ParsePrefix(m[1])
			if err != nil || p != p.Masked() || !p.Contains(dst) {
				return device.IPRoute{}, errRoute
			}
			count, err = strconv.Atoi(m[2])
			if err != nil || count < 1 || count > 256 {
				return device.IPRoute{}, errRoute
			}
			r.Prefix = p
			r.Default = p.Bits() == 0
		case strings.HasPrefix(line, "**via ") || strings.HasPrefix(line, "via "):
			continue
		case strings.HasPrefix(line, "*via "):
			h, ok := ipRouteHop(strings.TrimPrefix(line, "*via "))
			k := [3]string{h.Address, h.VRF, h.Interface}
			if !ok || seen[k] || len(r.NextHops) >= count {
				return device.IPRoute{}, errRoute
			}
			seen[k] = true
			r.NextHops = append(r.NextHops, h)
		default:
			return device.IPRoute{}, errRoute
		}
	}
	if !header || (!miss && !r.Prefix.IsValid()) || len(r.NextHops) != count {
		return device.IPRoute{}, errRoute
	}
	return r, nil
}

func ipRouteHop(row string) (device.IPNextHop, bool) {
	var hop device.IPNextHop
	f := strings.SplitN(row, ",", 8)
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	if len(f) < 4 {
		return hop, false
	}
	k := 1
	if !strings.HasPrefix(f[1], "[") {
		if len(f) < 5 || !routeLabel.MatchString(f[1]) {
			return hop, false
		}
		hop.Interface = f[1]
		k++
	}
	metric := routeMetric.FindStringSubmatch(f[k])
	if metric == nil || f[k+1] == "" || !routeLabel.MatchString(f[k+2]) {
		return hop, false
	}
	pref, e1 := strconv.ParseUint(metric[1], 10, 32)
	cost, e2 := strconv.ParseUint(metric[2], 10, 32)
	if e1 != nil || e2 != nil {
		return hop, false
	}
	hop.Preference, hop.Metric = uint32(pref), uint32(cost)
	hop.Protocol = f[k+2]
	return ipRouteVia(hop, f[0], row)
}

func ipRouteVia(hop device.IPNextHop, via, row string) (device.IPNextHop, bool) {
	addr, vrf, scoped := strings.Cut(via, "%")
	if scoped && (!routeVRF.MatchString(vrf) || strings.EqualFold(vrf, "all")) {
		return hop, false
	}
	hop.VRF = vrf
	if strings.EqualFold(addr, "Null0") {
		hop.Action = "discard"
		hop.Interface = "Null0"
		return hop, !scoped
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() || a.IsMulticast() {
		return hop, false
	}
	hop.Address = a.String()
	switch {
	case strings.EqualFold(hop.Interface, "Null0"):
		hop.Action = "discard"
	case strings.Contains(row, "encap:"):
		if !strings.HasSuffix(row, "encap: VXLAN") || a.IsUnspecified() {
			return hop, false
		}
		hop.Action = "vxlan"
	case hop.Protocol == "direct" || hop.Protocol == "local":
		if hop.Interface == "" || scoped {
			return hop, false
		}
		hop.Action = hop.Protocol
	case a.IsUnspecified():
		return hop, false
	case hop.Interface == "":
		hop.Action = "recursive"
	default:
		hop.Action = "forward"
	}
	return hop, true
}

// CheckRouteIdentity additionally requires a complete, parseable configuration
// whose management identity agrees with the target selected before login.
func CheckRouteIdentity(ctx context.Context, text, name string, mgmt netip.Addr) error {
	cfg, err := ParseConfig(ctx, text)
	if err != nil {
		return err
	}
	if !cfg.MatchesCollectionIdentity(name, mgmt) {
		return failure.New(failure.CodeDrifted, "fabric: route identity")
	}
	return nil
}
