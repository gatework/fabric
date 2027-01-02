package cli

import (
	"io"
	"strings"

	"github.com/gatework/netops/v2/term"
)

// topologyTable keeps the header as the first row so all cells share the
// same sanitization and terminal-width calculation.
type topologyTable struct {
	widths []int
	rows   [][]string
}

func newTopologyTable(header ...string) *topologyTable {
	t := &topologyTable{widths: make([]int, len(header))}
	t.Add(header...)
	return t
}

func (t *topologyTable) Add(cells ...string) {
	row := make([]string, len(t.widths))
	copy(row, cells)
	for i, cell := range row {
		row[i] = term.Dash(term.SingleLine(cell))
		t.widths[i] = max(t.widths[i], term.Width(row[i]))
	}
	t.rows = append(t.rows, row)
}

func (t *topologyTable) Len() int { return len(t.rows) - 1 }

func (t *topologyTable) render(w io.Writer, indent string) {
	var b strings.Builder
	b.WriteString(indent + "+")
	for _, width := range t.widths {
		b.WriteString(strings.Repeat("-", width+2) + "+")
	}
	b.WriteByte('\n')
	border := b.String()
	for i, row := range t.rows {
		b.WriteString(indent + "|")
		for j, cell := range row {
			b.WriteByte(' ')
			b.WriteString(cell)
			b.WriteString(strings.Repeat(" ", t.widths[j]-term.Width(cell)+1))
			b.WriteByte('|')
		}
		b.WriteByte('\n')
		if i == 0 || i == len(t.rows)-1 {
			b.WriteString(border)
		}
	}
	_, _ = io.WriteString(w, b.String())
}
