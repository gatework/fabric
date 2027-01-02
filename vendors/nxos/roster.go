package nxos

import (
	"context"
	"hash/maphash"
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/fabric/device"
)

// RosterDecoder assembles switches in one authorized read. Its zero value
// is ready for sequential use. Discard it when the read ends.
type RosterDecoder struct {
	scratch blockScratch
	seed    maphash.Seed
	last    map[evidence.Dimension]lastTable
}

type lastTable struct {
	hint uint64
	text string
	rows *device.State
}

// Assemble uses the same validation and coverage rules as Assemble.
// Only a complete nonempty show table with identical parser input can
// reuse rows. Configuration and device identity are always independent.
func (d *RosterDecoder) Assemble(ctx context.Context, id device.Identity, outputs map[string]string) *device.Switch {
	return assemble(ctx, id, outputs, d)
}

// Keep one small input per dimension. A hash match only justifies
// retaining a fresh parse: reuse always requires exact text equality.
func (d *RosterDecoder) parse(ctx context.Context, st *device.State, dim evidence.Dimension, text string, parse tableParser) (evidence.Status, []evidence.Issue) {
	if d == nil || len(text) > 32<<10 {
		r := parse(ctx, st, text)
		return r.status(), r.scan.Issues()
	}
	if d.last == nil {
		d.seed = maphash.MakeSeed()
		d.last = make(map[evidence.Dimension]lastTable)
	}
	prev, seen := d.last[dim]
	if prev.rows != nil && prev.text == text && copyTable(st, prev.rows, dim) {
		return evidence.StatusComplete, nil
	}
	next := lastTable{hint: maphash.String(d.seed, text)}
	if seen && prev.hint == next.hint {
		// Clean may have returned a substring of a much larger receipt.
		next.text = strings.Clone(text)
		text = next.text
	}
	r := parse(ctx, st, text)
	status, issues := r.status(), r.scan.Issues()
	if next.text != "" && status == evidence.StatusComplete && len(issues) == 0 && ctx.Err() == nil {
		rows := new(device.State)
		if copyTable(rows, st, dim) {
			next.rows = rows
		}
	}
	d.last[dim] = next
	return status, issues
}

// Copy exactly one dimension, including nested mutable fields. Never
// retain another switch's configuration, coverage or receipt metadata.
func copyTable(dst, src *device.State, dim evidence.Dimension) bool {
	switch dim {
	case device.DimNVEPeers:
		dst.NVEPeers = slices.Clone(src.NVEPeers)
	case device.DimNVEVNIs:
		dst.NVEVNIs = slices.Clone(src.NVEVNIs)
	case device.DimBGP:
		dst.BGP = src.BGP
		dst.BGP.Neighbors = slices.Clone(src.BGP.Neighbors)
	case device.DimOSPF:
		dst.OSPF = slices.Clone(src.OSPF)
	case device.DimVPC:
		if src.VPC == nil {
			return false
		}
		v := *src.VPC
		v.PeerLinks = slices.Clone(v.PeerLinks)
		v.Members = slices.Clone(v.Members)
		dst.VPC = &v
	case device.DimInterfaces:
		dst.Interfaces = slices.Clone(src.Interfaces)
	case device.DimPortChannels:
		dst.PortChannels = slices.Clone(src.PortChannels)
		for i, port := range src.PortChannels {
			dst.PortChannels[i].Members = slices.Clone(port.Members)
		}
	case device.DimMACs:
		dst.MACs = slices.Clone(src.MACs)
	case device.DimL2Routes:
		dst.L2Routes = slices.Clone(src.L2Routes)
		for i, route := range src.L2Routes {
			dst.L2Routes[i].NextHops = slices.Clone(route.NextHops)
		}
	case device.DimMACIPs:
		dst.MACIPs = slices.Clone(src.MACIPs)
		for i, route := range src.MACIPs {
			dst.MACIPs[i].NextHops = slices.Clone(route.NextHops)
		}
	case device.DimLLDP:
		dst.LLDP = slices.Clone(src.LLDP)
	case device.DimCDP:
		dst.Neighbors = slices.Clone(src.Neighbors)
	default:
		return false
	}
	return true
}
