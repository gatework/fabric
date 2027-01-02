package nxos

import (
	"cmp"
	"context"
	"iter"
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

const issueSamples = 20

// Bound malformed output diagnostics while retaining a count of omitted rows.
type showIssues struct {
	parse.Scanner
	count int
}

func (s *showIssues) Issue(code string, line int) {
	s.count++
	if s.count <= issueSamples {
		s.Scanner.Issue(code, line)
	}
}

func (s *showIssues) Issues() []evidence.Issue {
	issues := s.Scanner.Issues()
	if s.count > issueSamples {
		issues = append(issues, evidence.Issue{Code: "issues_omitted", Count: s.count - issueSamples})
	}
	return issues
}

func showLines(ctx context.Context, text string) iter.Seq[parse.Line] {
	return func(yield func(parse.Line) bool) {
		for line := range parse.Lines(text) {
			if line.Number%128 == 0 && ctx.Err() != nil {
				return
			}
			if !yield(line) {
				return
			}
		}
	}
}

// result is what one show parser produced.
type result struct {
	scan showIssues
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
func rejected(ctx context.Context, text string) (bool, error) {
	if len(text) > parse.DefaultMaxBytes {
		return false, parse.ErrLimit
	}
	// Most responses contain neither a command rejection nor enough
	// separators to reach the limit. Skip the second line-by-line scan.
	if (len(text) <= parse.DefaultMaxLines || strings.Count(text, "\n")+strings.Count(text, "\r") < parse.DefaultMaxLines) &&
		!strings.Contains(text, "% Invalid") && !strings.Contains(text, "% Incomplete") &&
		!strings.Contains(text, "Syntax error") && !strings.Contains(text, "not enabled") {
		return false, ctx.Err()
	}
	for line := range showLines(ctx, text) {
		if line.Number > parse.DefaultMaxLines {
			return false, parse.ErrLimit
		}
		t := strings.TrimSpace(line.Text)
		if strings.HasPrefix(t, "% Invalid") || strings.HasPrefix(t, "% Incomplete") ||
			strings.HasPrefix(t, "Syntax error") || featureDisabled(t) {
			return true, nil
		}
	}
	return false, ctx.Err()
}

// Ordinary configuration and table rows can contain arbitrary descriptions.
func featureDisabled(line string) bool {
	if !strings.Contains(line, "not enabled") {
		return false
	}
	switch {
	case strings.HasPrefix(line, "%"), strings.HasPrefix(line, "ERROR:"), strings.HasPrefix(line, "Error:"):
		return true
	}
	first, _, _ := strings.Cut(line, " ")
	switch strings.ToLower(first) {
	case "vpc", "bgp", "nve", "ospf", "lldp", "cdp", "evpn", "feature", "lacp":
		return strings.HasSuffix(strings.TrimSuffix(line, "."), "not enabled")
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
	status := record(ctx, sw, dim, text, nil)
	sw.Coverage = sw.Coverage.With(dim, status)
}

func record(ctx context.Context, sw *device.Switch, dim evidence.Dimension, text string, d *RosterDecoder) evidence.Status {
	if sw.Issues == nil {
		sw.Issues = map[evidence.Dimension][]evidence.Issue{}
	}
	resetObservation(sw, dim)
	status, issues := observe(ctx, sw, dim, text, d)
	if len(issues) > 0 {
		sw.Issues[dim] = issues
	} else {
		delete(sw.Issues, dim)
	}
	return status
}

// Each response replaces the previous table, including on failed refresh.
// Otherwise repeated reads can retain a vanished endpoint or healthy neighbor.
func resetObservation(sw *device.Switch, dim evidence.Dimension) {
	switch dim {
	case device.DimConfig:
		sw.Config = nil
	case device.DimLLDP:
		sw.State.LLDP = nil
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

func observe(ctx context.Context, sw *device.Switch, dim evidence.Dimension, text string, d *RosterDecoder) (evidence.Status, []evidence.Issue) {
	if err := ctx.Err(); err != nil {
		return evidence.StatusFailed, []evidence.Issue{{Code: string(capture.ParseFailure(err))}}
	}
	if !utf8.ValidString(text) {
		return evidence.StatusFailed, []evidence.Issue{{Code: IssueInvalidUTF8}}
	}
	unsupported, err := rejected(ctx, text)
	if err != nil {
		return evidence.StatusFailed, []evidence.Issue{{Code: string(capture.ParseFailure(err))}}
	}
	if unsupported {
		return evidence.StatusUnsupported, []evidence.Issue{{Code: IssueUnsupported}}
	}
	if dim == device.DimConfig {
		var scratch *blockScratch
		if d != nil {
			scratch = &d.scratch
		}
		cfg, err := parseConfig(ctx, text, scratch)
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
		if sw.Configured() && (Absent(sw.Config, dim) || dim == device.DimPortChannels && EmptyPortChannelTable(sw.Config)) {
			return evidence.StatusComplete, nil
		}
		return evidence.StatusPartial, []evidence.Issue{{Code: IssueHeaderMissing}}
	}
	parse, ok := showParser(dim)
	if !ok {
		return evidence.StatusUnsupported, []evidence.Issue{{Code: IssueUnsupported}}
	}
	status, issues := d.parse(ctx, &sw.State, dim, text, parse)
	if err := ctx.Err(); err != nil {
		resetObservation(sw, dim)
		return evidence.StatusFailed, []evidence.Issue{{Code: string(capture.ParseFailure(err))}}
	}
	return status, issues
}

type tableParser func(context.Context, *device.State, string) *result

func showParser(dim evidence.Dimension) (tableParser, bool) {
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
		return parsePortChannels, true
	case device.DimMACs:
		return parseMACs, true
	case device.DimL2Routes:
		return parseL2Routes, true
	case device.DimMACIPs:
		return parseMACIPs, true
	case device.DimLLDP:
		return parseLLDP, true
	case device.DimCDP:
		return parseCDP, true
	default:
		return nil, false
	}
}
