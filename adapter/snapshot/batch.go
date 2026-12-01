package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/store/disk"
)

// DeviceReceipt records a target even if it yielded no usable output file.
type DeviceReceipt struct {
	cache.Receipt

	Mgmt     string `json:"mgmt"`
	Commands int    `json:"commands"`
	Error    string `json:"error,omitempty"`
}

// Batch names the immutable input to subsequent queries.
type Batch struct {
	Environment string          `json:"environment,omitempty"`
	StartedAt   time.Time       `json:"started_at,omitzero"`
	FinishedAt  time.Time       `json:"finished_at,omitzero"`
	Path        string          `json:"path"`
	Latest      string          `json:"latest,omitempty"`
	Devices     []DeviceReceipt `json:"devices"`
	Failed      int             `json:"failed"`
}

// ReadBatch is read-only. Historical batches without a manifest return an empty receipt list.
func ReadBatch(ctx context.Context, path string) (*Batch, error) {
	body, _, err := disk.ReadFile(ctx, filepath.Join(path, "collection.json"), 64<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return &Batch{Path: path}, nil
	}
	if err != nil {
		return nil, err
	}
	var b Batch
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, fmt.Errorf("snapshot: collection.json: %w", err)
	}
	if b.Devices == nil {
		return nil, errors.New("collection.json 缺少设备清单")
	}
	seen := make(map[netip.Addr]bool, len(b.Devices))
	for _, r := range b.Devices {
		a, err := netip.ParseAddr(r.Mgmt)
		if err != nil || seen[a] || r.Device.Mgmt.IsValid() && r.Device.Mgmt != a {
			return nil, fmt.Errorf("collection.json 设备地址无效、重复或不匹配 %q", r.Mgmt)
		}
		seen[a] = true
	}
	b.Path = path
	return &b, nil
}

// Directories limits filesystem reads to the selection with saved command evidence.
// A historical directory without a manifest is indexed from its device folders.
func (b *Batch) Directories() ([]string, error) {
	dirs, err := List(b.Path)
	if err != nil || b.Devices == nil {
		return dirs, err
	}
	stored := make(map[string]bool, len(b.Devices))
	for _, r := range b.Devices {
		stored[r.Mgmt] = r.Stored
	}
	return slices.DeleteFunc(dirs, func(dir string) bool { return !stored[filepath.Base(dir)] }), nil
}
