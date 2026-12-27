package snapshot

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/backup"
	shared "github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric/vendors/nxos"
)

// CaptureReader reads a source entry, keeping only the requested commands.
type CaptureReader func(ctx context.Context, entry string, keep func(string) bool) (capture.Capture, error)

// OpenSource adapts canonical backup receipts to the same NX-OS observations
// used by runtime snapshots. A missing configuration stays a missing dimension.
func OpenSource(ctx context.Context, root string) ([]string, CaptureReader, error) {
	if _, err := os.Stat(filepath.Join(root, "plan.json")); errors.Is(err, os.ErrNotExist) {
		dirs, err := List(root)
		return dirs, ReadCapture, err
	} else if err != nil {
		return nil, nil, fmt.Errorf("snapshot: inspect backup: %w", err)
	}
	dir, err := backup.Open(ctx, root)
	if err != nil {
		return nil, nil, err
	}
	var hosts []string
	for _, r := range dir.Records() {
		hosts = append(hosts, r.Host.String())
	}
	return hosts, func(ctx context.Context, name string, keep func(string) bool) (capture.Capture, error) {
		host, err := netip.ParseAddr(name)
		if err != nil {
			return capture.Capture{}, fmt.Errorf("snapshot: invalid backup entry: %w", err)
		}
		c := capture.Capture{Host: host}
		if keep != nil && !keep(nxos.RunningConfig) {
			return c, nil
		}
		raw, at, found, err := dir.Read(ctx, host, 64<<20)
		o := capture.Output{Command: nxos.RunningConfig, RecordedAt: at, Raw: raw}
		if err != nil || !found {
			if ctx.Err() != nil {
				return c, ctx.Err()
			}
			o.Failure = failure.CodeIncomplete
		}
		c.Outputs = []capture.Output{o}
		return c, nil
	}, nil
}

// SetSource reads only recorded members of a bound immutable set. The shared
// reader checks selected bodies against the manifest before returning them.
func SetSource(set *shared.Set, includeMissing bool) ([]string, CaptureReader) {
	hosts := make([]string, 0, len(set.Manifest.Members))
	for _, m := range set.Manifest.Members {
		if m.Device.Platform != nxos.Platform {
			continue
		}
		// A runtime export has no switch directory for a missing target.
		// Preserve the distinction between unobserved and refused plan targets.
		if !includeMissing && set.Manifest.Kind == "runtime" && m.Status != "available" && m.Status != "partial" {
			continue
		}
		hosts = append(hosts, m.Device.Mgmt.String())
	}
	return hosts, func(ctx context.Context, name string, keep func(string) bool) (capture.Capture, error) {
		host, err := netip.ParseAddr(name)
		if err != nil {
			return capture.Capture{}, fmt.Errorf("snapshot: invalid member address: %w", err)
		}
		if set.Manifest.Kind == "runtime" {
			return set.ReadCommands(ctx, host, keep)
		}
		c := capture.Capture{Host: host}
		if keep != nil && !keep(nxos.RunningConfig) {
			return c, nil
		}
		raw, m, err := set.ReadConfig(ctx, host)
		if !includeMissing && err != nil && m.Status != "available" && errors.Is(err, os.ErrNotExist) {
			c.Outputs = []capture.Output{{Command: nxos.RunningConfig, Failure: failure.CodeIncomplete}}
			return c, nil
		}
		if err == nil {
			c.Outputs = []capture.Output{{Command: nxos.RunningConfig, Raw: raw, RecordedAt: m.ObservedAt}}
		}
		return c, err
	}
}
