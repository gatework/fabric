package nxos

import (
	"context"
	"regexp"
	"strings"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
)

// promptLine matches an NX-OS prompt such as "leaf1#" or "leaf1(config)#".
var promptLine = regexp.MustCompile(`^[\w.:/-]+(\([\w-]+\))?[#>]\s*$`)

// Text returns the NX-OS parser input from one command receipt.
func Text(ctx context.Context, o capture.Output) string {
	if ctx.Err() != nil {
		return ""
	}
	return Clean(o.Raw, o.Command, o.Prompt)
}

// Clean turns a terminal receipt into command output: carriage returns are
// removed, and so are the echoed command on the first line and the closing
// prompt on the last. A recorded prompt can extend the heuristic length
// bound but cannot turn an arbitrary data row into a prompt.
//
// It slices instead of splitting: receipts are megabytes and loaded by
// the thousand.
func Clean(raw, command, prompt string) string {
	text := raw
	if strings.IndexByte(text, '\x00') >= 0 {
		text = strings.ReplaceAll(text, "\x00", "")
	}
	if strings.IndexByte(text, '\r') >= 0 {
		text = strings.ReplaceAll(text, "\r", "")
	}
	if first, rest, _ := strings.Cut(text, "\n"); strings.TrimSpace(first) == strings.TrimSpace(command) {
		text = rest
	}
	prompt = strings.TrimSpace(strings.ReplaceAll(prompt, "\x00", ""))
	for {
		text = strings.TrimRight(text, " \t\n")
		start := strings.LastIndexByte(text, '\n') + 1
		last := strings.TrimSpace(text[start:])
		if last == "" {
			return ""
		}
		if (len(last) >= 80 && last != prompt) || !promptLine.MatchString(last) {
			return text
		}
		text = text[:start]
	}
}

// UsableOutput keeps failed or identity-conflicted observations available for
// audit without using their bodies to infer facts about this switch.
func UsableOutput(o capture.Output) bool {
	return o.OK() && o.Identity != evidence.IdentityMismatch
}

// Outputs returns each command’s last answer only if that attempt succeeded
// and the device did not contradict its expected identity.
func Outputs(ctx context.Context, c capture.Capture) map[string]string {
	out := make(map[string]string, len(c.Outputs))
	for _, o := range c.Outputs {
		if UsableOutput(o) {
			out[o.Command] = Text(ctx, o)
		} else {
			delete(out, o.Command)
		}
	}
	return out
}
