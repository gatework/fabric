package nxos

import (
	"cmp"
	"context"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/fabric/device"
)

// Issue codes recorded by the show parsers.
const (
	IssueUnparsedLine    = "unparsed_line"
	IssueUnsupported     = "command_unsupported"
	IssueInvalidUTF8     = "invalid_utf8"
	IssueHeaderMissing   = "header_missing"
	IssueCountMismatch   = "count_mismatch"
	IssueConfigMalformed = "configuration_malformed"
)

// result is what one show parser produced.
type result struct {
	scan parse.Scanner
	// header is set once a table header was recognized; a non-empty
	// output without a header is not understood.
	header bool
	empty  bool
}

func (r *result) status() evidence.Status {
	if !r.header && !r.empty {
		r.scan.Issue(IssueHeaderMissing, 0)
		return evidence.StatusPartial
	}
	return r.scan.Status(true)
}

// rejected reports output that says the command is unknown or the feature
// is off.
func rejected(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "% Invalid") || strings.HasPrefix(t, "% Incomplete") ||
			strings.Contains(t, "not enabled") || strings.HasPrefix(t, "Syntax error") {
			return true
		}
	}
	return false
}

func blank(text string) bool { return strings.TrimSpace(text) == "" }

// dashes reports a separator row made of '-', '+' and spaces.
func dashes(t string) bool {
	return t != "" && strings.Trim(t, "-+ ") == ""
}

// Observe parses the output of the command collected for dim and records
// it in the switch: the state table, the coverage status and issues.
func Observe(ctx context.Context, sw *device.Switch, dim evidence.Dimension, text string) {
	if sw.Issues == nil {
		sw.Issues = map[evidence.Dimension][]evidence.Issue{}
	}
	resetObservation(sw, dim)
	status, issues := observe(ctx, sw, dim, text)
	sw.Coverage = sw.Coverage.With(dim, status)
	if len(issues) > 0 {
		sw.Issues[dim] = issues
	} else {
		delete(sw.Issues, dim)
	}
}

// Each response replaces the previous table, including on failed refresh.
// Otherwise repeated reads can retain a vanished endpoint or healthy neighbor.
func resetObservation(sw *device.Switch, dim evidence.Dimension) {
	switch dim {
	case device.DimConfig:
		sw.Config = nil
	case device.DimCDP:
		sw.State.Neighbors = nil
	case device.DimNVEPeers:
		sw.State.NVEPeers = nil
	case device.DimNVEVNIs:
		sw.State.NVEVNIs = nil
	case device.DimBGP:
		sw.State.BGP = device.BGPSummary{}
	case device.DimOSPF:
		sw.State.OSPF = nil
	case device.DimVPC:
		sw.State.VPC = nil
	case device.DimInterfaces:
		sw.State.Interfaces = nil
	case device.DimPortChannels:
		sw.State.PortChannels = nil
	case device.DimMACs:
		sw.State.MACs = nil
	case device.DimL2Routes:
		sw.State.L2Routes = nil
	case device.DimMACIPs:
		sw.State.MACIPs = nil
	}
}

func observe(ctx context.Context, sw *device.Switch, dim evidence.Dimension, text string) (evidence.Status, []evidence.Issue) {
	if err := ctx.Err(); err != nil {
		return evidence.StatusFailed, []evidence.Issue{{Code: string(capture.ParseFailure(err))}}
	}
	if !utf8.ValidString(text) {
		return evidence.StatusFailed, []evidence.Issue{{Code: IssueInvalidUTF8}}
	}
	if rejected(text) {
		return evidence.StatusUnsupported, []evidence.Issue{{Code: IssueUnsupported}}
	}
	if dim == device.DimConfig {
		cfg, err := ParseConfig(ctx, text)
		if err != nil || cfg.Fingerprint == string(evidence.DigestString("")) {
			return evidence.StatusFailed, []evidence.Issue{{Code: cmp.Or(string(capture.ParseFailure(err)), IssueConfigMalformed)}}
		}
		sw.Config = cfg
		if sw.Name == "" {
			sw.Name = cfg.Hostname
		}
		return evidence.StatusComplete, nil
	}
	if blank(text) {
		if sw.Configured() && Absent(sw.Config, dim) {
			return evidence.StatusComplete, nil
		}
		return evidence.StatusPartial, []evidence.Issue{{Code: IssueHeaderMissing}}
	}
	parse, ok := showParser(ctx, dim)
	if !ok {
		return evidence.StatusUnsupported, []evidence.Issue{{Code: IssueUnsupported}}
	}
	r := parse(&sw.State, text)
	if err := ctx.Err(); err != nil {
		resetObservation(sw, dim)
		return evidence.StatusFailed, []evidence.Issue{{Code: string(capture.ParseFailure(err))}}
	}
	return r.status(), r.scan.Issues()
}

func showParser(ctx context.Context, dim evidence.Dimension) (func(*device.State, string) *result, bool) {
	switch dim {
	case device.DimNVEPeers:
		return parseNVEPeers, true
	case device.DimNVEVNIs:
		return parseNVEVNIs, true
	case device.DimBGP:
		return parseBGPSummary, true
	case device.DimOSPF:
		return parseOSPF, true
	case device.DimVPC:
		return parseVPC, true
	case device.DimInterfaces:
		return parseInterfaces, true
	case device.DimPortChannels:
		return func(st *device.State, text string) *result { return parsePortChannels(ctx, st, text) }, true
	case device.DimMACs:
		return parseMACs, true
	case device.DimL2Routes:
		return parseL2Routes, true
	case device.DimMACIPs:
		return parseMACIPs, true
	case device.DimCDP:
		return parseCDP, true
	default:
		return nil, false
	}
}
