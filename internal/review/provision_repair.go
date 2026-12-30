package review

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"
)

// ProvisionReceipt distinguishes a visible intent replacement from a durable
// intent and plan. Once Committed, retry only recovery, never the allocation.
type ProvisionReceipt struct {
	PreviewDigest string `json:"preview_digest,omitempty"`
	Confirmed     bool   `json:"confirmed"`
	Replayed      bool   `json:"replayed,omitempty"`
	Indexed       bool   `json:"indexed,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
	Committed     bool   `json:"committed"`
	Saved         bool   `json:"saved"`
	Phase         string `json:"phase,omitempty"`
	Revision      string `json:"revision"`
	IntentDigest  string `json:"intent_digest,omitempty"`
	PlanID        string `json:"plan_id,omitempty"`
	Path          string `json:"-"`
}

// RepairProvision verifies both revisions and the entire staged or published
// plan. It never rewrites an intent, allocates resources or contacts devices.
func RepairProvision(ctx context.Context, intentPath, plans, environment string, expected ProvisionReceipt) (r ProvisionReceipt, err error) {
	if !evidence.Digest(expected.Revision).Valid() || !evidence.Digest(expected.IntentDigest).Valid() ||
		expected.PlanID != "" && !evidence.Digest(expected.PlanID).Valid() {
		return r, ErrTampered
	}
	intentPath, err = filepath.EvalSymlinks(intentPath)
	if err != nil {
		return r, err
	}
	lock, err := disk.Lock(ctx, intentPath+".lock", 5*time.Second)
	if err != nil {
		return r, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	for _, pair := range []struct{ path, digest string }{{intentPath, expected.IntentDigest}, {intentPath + ".bak", expected.Revision}} {
		_, digest, err := disk.ReadFile(ctx, pair.path, 16<<20)
		if err != nil {
			return r, fmt.Errorf("workflow: read recovery revision: %w", err)
		}
		if digest != pair.digest {
			return r, ErrIntentChanged
		}
	}
	r = ProvisionReceipt{RequestID: expected.RequestID, Committed: true, Phase: "intent_sync", Revision: expected.Revision, IntentDigest: expected.IntentDigest, PlanID: expected.PlanID}
	if r.RequestID != "" {
		record, err := matchingSaveRecord(ctx, intentPath, r)
		if err != nil {
			return r, err
		}
		r.PreviewDigest, r.Confirmed = record.Receipt.PreviewDigest, record.Receipt.Confirmed
	}
	if err := disk.SyncDir(filepath.Dir(intentPath)); err != nil {
		return r, err
	}
	var pending bool
	if r.PlanID != "" {
		r.Phase = "manifest_verify"
		parent, err := store.OpenExisting(plans)
		if err != nil {
			return r, err
		}
		r.Path = filepath.Join(parent.Root(), r.PlanID)
		pending, err = verifyProvisionManifest(ctx, r, environment)
		if err != nil {
			return r, err
		}
	}
	return publishProvision(ctx, r, pending)
}

func verifyProvisionManifest(ctx context.Context, r ProvisionReceipt, environment string) (bool, error) {
	info, err := os.Lstat(r.Path)
	if err != nil || !info.IsDir() {
		return false, errors.Join(ErrTampered, err)
	}
	var name string
	for _, candidate := range []string{pendingManifest, manifestName} {
		info, err := os.Lstat(filepath.Join(r.Path, candidate))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || name != "" {
			return false, errors.Join(ErrTampered, err)
		}
		name = candidate
	}
	if name == "" {
		return false, ErrTampered
	}
	b, err := readBundleManifest(ctx, r.Path, name)
	if err != nil {
		return false, err
	}
	if b.ID != r.PlanID || string(b.Intent) != r.IntentDigest || b.Environment != "" && b.Environment != environment || len(b.Items) == 0 {
		return false, ErrTampered
	}
	return name == pendingManifest, b.RefusalError()
}
