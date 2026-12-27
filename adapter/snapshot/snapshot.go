package snapshot

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/capture"
	shared "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric/vendors/nxos"
)

// ErrCorrupt reports a capture whose output does not match its sidecar.
var ErrCorrupt = shared.ErrCorrupt

const maxOutput = shared.MaxOutput

// Sidecar is the shared command receipt metadata.
type Sidecar = shared.Sidecar

// Output is one command's cleaned output.
type Output struct {
	Command    string
	Text       string
	Digest     string
	RecordedAt time.Time
}

// Capture is everything captured from one switch.
type Capture struct {
	Mgmt    netip.Addr
	Outputs map[string]Output
}

// List returns the switch directories under root in address order.
func List(root string) ([]string, error) { return shared.List(root) }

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
		c, err := readSome(ctx, d, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// Read reads one switch directory. The directory name is parsed as the
// management address when it is one.
func Read(dir string) (Capture, error) { return ReadSome(dir, nil) }

// ReadSome projects the successful answers of the selected commands.
func ReadSome(dir string, keep func(command string) bool) (Capture, error) {
	return readSome(context.Background(), dir, keep)
}

func readSome(ctx context.Context, dir string, keep func(string) bool) (Capture, error) {
	raw, err := ReadCapture(ctx, dir, keep)
	c := Capture{Mgmt: raw.Host, Outputs: make(map[string]Output, len(raw.Outputs))}
	for _, o := range raw.Outputs {
		if o.OK() {
			c.Outputs[o.Command] = Output{o.Command, nxos.Text(ctx, o), string(o.Digest()), o.RecordedAt}
		}
	}
	return c, err
}

// Clean removes the echo and prompts from an NX-OS receipt.
func Clean(raw, command, prompt string) string { return nxos.Clean(raw, command, prompt) }

// ReadCapture reads selected raw receipts from a fixed Fabric or Connector export.
func ReadCapture(ctx context.Context, dir string, keep func(string) bool) (capture.Capture, error) {
	return shared.ReadDirSome(ctx, dir, keep)
}
