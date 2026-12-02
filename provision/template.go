package provision

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/device"
)

// PortStyle is a reproducible configuration shape found on one or more host connections.
type PortStyle struct {
	ID       string     `json:"id"`
	Samples  int        `json:"samples"`
	Example  string     `json:"example"`
	Settings AccessLink `json:"settings"`
}

// PortCatalog indexes the same samples by logical port, member port and style ID.
type PortCatalog struct {
	styles map[string]*PortStyle
	refs   map[string]string
}

// DiscoverPortStyles groups configurations from complete backups. A vPC pair
// counts as one sample and either peer or any member can identify that sample.
func DiscoverPortStyles(in *fabric.Intent, switches []*device.Switch) (*PortCatalog, error) {
	c := &PortCatalog{styles: make(map[string]*PortStyle), refs: make(map[string]string)}
	idx, err := newTemplateInventory(in, switches)
	if err != nil {
		return nil, err
	}
	for _, sw := range slices.Sorted(maps.Keys(idx.switches)) {
		s := idx.switches[sw]
		for _, name := range slices.SortedFunc(maps.Keys(s.Config.Interfaces), device.ComparePorts) {
			i := s.Config.Interfaces[name]
			if !idx.hostPort(s, i) || i.ChannelGroup != 0 || c.refs[sw+":"+name] != "" {
				continue
			}
			link, refs := idx.sample(s, i)
			c.add(link, refs)
		}
	}
	return c, nil
}

// Styles returns configuration styles in deterministic ID order.
func (c *PortCatalog) Styles() []PortStyle {
	out := make([]PortStyle, 0, len(c.styles))
	for _, id := range slices.Sorted(maps.Keys(c.styles)) {
		style := *c.styles[id]
		style.Settings.Members = slices.Clone(style.Settings.Members)
		style.Settings.Issues = slices.Clone(style.Settings.Issues)
		out = append(out, style)
	}
	return out
}

// Select builds a fillable sheet in selection order. Each selected sample
// contributes one link with placeholders for the new server's cabling.
func (c *PortCatalog) Select(references, styles []string) (AssignmentSheet, error) {
	var sheet AssignmentSheet
	add := func(id string) {
		link := c.styles[id].Settings
		link.ID = fmt.Sprintf("link-%d", len(sheet.Links)+1)
		link.Members = slices.Clone(link.Members)
		link.Issues = slices.Clone(link.Issues)
		sheet.Links = append(sheet.Links, link)
	}
	for _, ref := range references {
		sw, port, ok := strings.Cut(ref, ":")
		name, _ := device.CanonicalInterface(port)
		id, found := c.refs[sw+":"+name]
		if !ok || !found {
			return sheet, fmt.Errorf("%w: %s is not a host port sample in the backup", ErrNotFound, ref)
		}
		add(id)
	}
	for _, id := range styles {
		if _, ok := c.styles[id]; !ok {
			return sheet, fmt.Errorf("%w: port style %q", ErrNotFound, id)
		}
		add(id)
	}
	return sheet, nil
}

func (c *PortCatalog) add(link AccessLink, refs []string) {
	if len(refs) == 0 {
		return
	}
	// Settings contain only typed scalars, slices and text. The digest excludes
	// the origin and target identifiers for reproducible cross-device grouping.
	raw, _ := json.Marshal(link)
	hash := sha256.Sum256(raw)
	id := fmt.Sprintf("%s-%s-%x", link.Kind, link.Mode, hash[:8])
	style := c.styles[id]
	if style == nil {
		style = &PortStyle{ID: id, Example: refs[0], Settings: link}
		c.styles[id] = style
	}
	style.Samples++
	for _, ref := range refs {
		c.refs[ref] = id
	}
}
