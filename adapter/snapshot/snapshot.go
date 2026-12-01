package snapshot

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"

	"time"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/failure"
	shared "github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric/vendors/nxos"
)

// ErrCorrupt reports a capture whose output does not match its sidecar.
var ErrCorrupt = shared.ErrCorrupt

// Output is one command's cleaned output.
type Output struct {
	Command    string
	Text       string
	Digest     string
	RecordedAt time.Time
}

// Capture is everything captured from one switch.
type Capture struct {
	Mgmt     netip.Addr
	Outputs  map[string]Output
	Failures map[string]failure.Code
}

// List returns the switch directories under root in address order.
// Directories whose name is not an address are ignored.
func List(root string) ([]string, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	return shared.List(root)
}

// Raw loads the complete, verified command receipts of one switch.
func Raw(ctx context.Context, dir string) (capture.Capture, error) {
	return shared.ReadLegacyDir(ctx, dir, nil)
}

// Write commits the command receipts of one switch atomically.
func Write(ctx context.Context, root string, c capture.Capture) error {
	return shared.WriteDir(ctx, filepath.Join(root, c.Host.String()), c)
}

// ReadAll reads every switch directory under root, in address order.
func ReadAll(ctx context.Context, root string) ([]Capture, error) {
	dirs, err := List(root)
	if err != nil {
		return nil, err
	}
	out := make([]Capture, 0, len(dirs))
	for _, d := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("snapshot: %w", err)
		}
		c, err := ReadSome(ctx, d, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// Read reads one switch directory. The directory name is parsed as the
// management address when it is one.
func Read(dir string) (Capture, error) { return ReadSome(context.Background(), dir, nil) }

// ReadSome verifies each selected receipt before exposing complete answers.
func ReadSome(ctx context.Context, dir string, keep func(command string) bool) (Capture, error) {
	raw, err := shared.ReadLegacyDir(ctx, dir, keep)
	if err != nil {
		return Capture{}, err
	}
	return FromCapture(ctx, raw, nil)
}

// FromCapture selects and normalizes the successful command receipts from a verified capture.
func FromCapture(ctx context.Context, raw capture.Capture, keep func(string) bool) (Capture, error) {
	c := Capture{Mgmt: raw.Host, Outputs: make(map[string]Output), Failures: make(map[string]failure.Code)}
	for _, o := range raw.Outputs {
		if keep != nil && !keep(o.Command) {
			continue
		}
		if !o.OK() {
			delete(c.Outputs, o.Command)
			c.Failures[o.Command] = o.Failure
			continue
		}
		delete(c.Failures, o.Command)
		text, err := nxos.Body(ctx, o)
		if err != nil {
			return Capture{}, fmt.Errorf("snapshot: normalize %q: %w", o.Command, err)
		}
		c.Outputs[o.Command] = Output{Command: o.Command, Text: text, Digest: string(o.Digest()), RecordedAt: o.RecordedAt}
	}
	return c, nil
}

// Clean returns the NX-OS command body from a standalone capture.
func Clean(raw, command, prompt string) string {
	return nxos.Text(context.Background(), capture.Output{Raw: raw, Command: command, Prompt: prompt})
}
