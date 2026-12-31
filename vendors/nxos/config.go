package nxos

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
	"github.com/gatework/netops/v2/set"

	"github.com/gatework/fabric/device"
)

// ErrMalformed reports invalid configuration input or a malformed managed value.
var ErrMalformed = errors.New("nxos: malformed input")

// Limits bounds accepted configuration text.
var configLimits = parse.Limits{MaxBytes: 32 << 20, MaxLines: 500_000}

// ParseConfig parses "show running-config" output. Lines the model does not
// cover are counted by keyword in Config.Unparsed and never fail the parse.
func ParseConfig(ctx context.Context, text string) (*device.Config, error) {
	return parseConfig(ctx, text, nil)
}

func parseConfig(ctx context.Context, text string, scratch *blockScratch) (*device.Config, error) {
	if !utf8.ValidString(text) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrMalformed)
	}
	cfg := device.NewConfig()
	cfg.Management.DomainLookup = true
	p := configParser{cfg: cfg, scratch: scratch}
	if err := p.parse(ctx, text); err != nil {
		return nil, capture.ParseError("nxos: configuration", err)
	}
	if p.malformed {
		return nil, fmt.Errorf("%w: invalid overlay configuration", ErrMalformed)
	}
	cfg.Fingerprint = string(evidence.DigestString(fingerprintText(text)))
	if err := ctx.Err(); err != nil {
		return nil, capture.ParseError("nxos: configuration", err)
	}
	return cfg, nil
}

type configParser struct {
	malformed bool
	scratch   *blockScratch
	cfg       *device.Config
	replay    bool                 // configuration commands can replace observed addresses
	infra     *set.Builder[uint16] // nil until the first valid infra-vlans clause
}

// Configuration needs a single forward pass. Apply the same physical line
// and byte limits as parse.New without retaining its index and raw digest.
func (p *configParser) parse(ctx context.Context, text string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(text) > configLimits.MaxBytes {
		return &parse.LimitError{Resource: "bytes", Limit: configLimits.MaxBytes, Observed: len(text)}
	}
	if err := walkBlocks(ctx, text, p.top, p.scratch); err != nil {
		return err
	}
	if p.infra != nil {
		p.cfg.NVEInfraVLANs = new(p.infra.Build())
	}
	return ctx.Err()
}

func (p *configParser) unparsed(n *node) {
	if p.cfg.Unparsed == nil {
		p.cfg.Unparsed = map[string]int{}
	}
	key := n.arg(0)
	if len(n.fields) > 1 && (key == "ip" || key == "no" || key == "hardware" || key == "system") {
		key += " " + n.arg(1)
	}
	p.cfg.Unparsed[key]++
}

// top dispatches one top-level block.
func (p *configParser) top(n *node) {
	if p.replay && p.removeTop(n) {
		return
	}
	switch {
	case n.has("version"):
		p.cfg.Version = n.arg(1)
	case n.has("hostname") || n.has("switchname"):
		p.cfg.Hostname = n.arg(1)
	case n.has("feature"):
		p.cfg.Features[n.rest(1)] = true
	case n.has("nv", "overlay", "evpn"):
		p.cfg.Features["nv overlay evpn"] = true
	case n.has("fabric", "forwarding", "anycast-gateway-mac"):
		p.anycastMAC(n)
	case n.has("system", "nve", "infra-vlans"):
		p.infraVLANs(n)
	case n.has("hardware", "access-list", "tcam", "region"):
		size, err := strconv.Atoi(n.arg(5))
		if err == nil {
			p.cfg.TCAMRegions[n.arg(4)] = size
		}
	case n.has("vlan"):
		p.vlan(n)
	case n.has("vrf", "context"):
		p.vrf(n)
	case n.has("interface"):
		p.iface(n)
	case n.has("evpn"):
		p.evpn(n)
	case n.has("router", "bgp"):
		p.bgp(n)
	case n.has("router", "ospf"):
		p.ospf(n)
	case n.has("vpc", "domain"):
		p.vpc(n)
	case n.has("ip", "access-list"):
		p.cfg.ACLs[n.arg(2)] += len(n.children)
	case n.has("ip", "prefix-list"):
		p.cfg.PrefixLists[n.arg(2)]++
	case n.has("route-map"):
		p.cfg.RouteMaps[n.arg(1)]++
	case n.has("ip", "route"):
		p.staticRoute("default", n)
	default:
		if !p.management(n) {
			p.unparsed(n)
		}
	}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

// digest returns a short, non-reversible tag for a secret so that drift in
// shared keys is detectable without storing them.
func digest(secret string) string {
	return string(evidence.DigestString(secret))[:16]
}

// after returns the word following key in fields, or "".
func after(fields []string, key string) string {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == key {
			return fields[i+1]
		}
	}
	return ""
}

func contains(fields []string, word string) bool { return slices.Contains(fields, word) }

func joinFrom(fields []string, i int) string {
	if i >= len(fields) {
		return ""
	}
	return strings.Join(fields[i:], " ")
}
