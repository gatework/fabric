package nxos

import (
	"context"
	"strings"

	"github.com/gatework/netops/v2/parse"
)

// node is one configuration line and the lines indented beneath it.
type node struct {
	text     string
	fields   []string
	children []*node
}

// arg returns the i-th field or "".
func (n *node) arg(i int) string {
	if i < len(n.fields) {
		return n.fields[i]
	}
	return ""
}

// rest returns the text after the first k fields.
func (n *node) rest(k int) string {
	return strings.Join(n.fields[min(k, len(n.fields)):], " ")
}

// has reports whether the line starts with the given words.
func (n *node) has(words ...string) bool {
	if len(n.fields) < len(words) {
		return false
	}
	for i, w := range words {
		if n.fields[i] != w {
			return false
		}
	}
	return true
}

// A roster can contain thousands of configurations. Reuse space for the
// first few lines in each block. Larger blocks and lines grow normally.
// No parsed values or source text survive in this buffer between switches.
type blockScratch [16]struct {
	line     node
	fields   [8]string
	children [8]*node
}

func (s *blockScratch) newNode(i int) *node {
	if s == nil || i >= len(s) {
		return new(node)
	}
	slot := &s[i]
	slot.line.fields = slot.fields[:0]
	slot.line.children = slot.children[:0]
	return &slot.line
}

// walkBlocks dispatches a complete top-level block as soon as the next
// begins. Only strings may escape the visitor. Nodes and slices belong
// to this invocation and are reused across blocks.
func walkBlocks(ctx context.Context, source string, visit func(*node), scratch *blockScratch) error {
	if scratch != nil {
		defer clear(scratch[:])
	}
	type frame struct {
		indent int
		n      *node
	}
	var block []*node
	used := 0
	var stack []frame
	for line := range parse.Lines(source) {
		if line.Number > configLimits.MaxLines {
			return &parse.LimitError{Resource: "lines", Limit: configLimits.MaxLines, Observed: line.Number}
		}
		if line.Number%128 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		text := strings.TrimRight(line.Text, " \t\r")
		trimmed := strings.TrimLeft(text, " \t")
		// ParseConfig validated the whole text as UTF-8.
		if trimmed == "" || trimmed[0] == '!' {
			continue
		}
		indent := len(text) - len(trimmed)
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 && used != 0 {
			visit(block[0])
			used = 0
		}
		if used == len(block) {
			block = append(block, scratch.newNode(used))
		}
		n := block[used]
		used++
		n.text = trimmed
		n.fields = n.fields[:0]
		n.children = n.children[:0]
		for word := range strings.FieldsSeq(trimmed) {
			n.fields = append(n.fields, word)
		}
		if len(stack) != 0 {
			parent := stack[len(stack)-1].n
			parent.children = append(parent.children, n)
		}
		stack = append(stack, frame{indent: indent, n: n})
	}
	if used != 0 {
		visit(block[0])
	}
	return nil
}

// fingerprintText normalizes configuration text for fingerprinting: line
// endings and trailing blanks are dropped, and so are the echoed command
// and the header lines NX-OS rewrites on every display or change.
func fingerprintText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	first := true
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if first {
			first = false
			if strings.HasPrefix(strings.TrimSpace(line), "show running-config") {
				continue
			}
		}
		if strings.HasPrefix(line, "!Time:") || strings.HasPrefix(line, "!Running configuration last done") ||
			strings.HasPrefix(line, "!No configuration change") || strings.HasPrefix(line, "!Command:") {
			continue
		}
		_, _ = b.WriteString(line)
		_ = b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
