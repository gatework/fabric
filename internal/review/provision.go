package review

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	inventory "github.com/gatework/fabric/internal/fleet"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/provision"
)

// ProvisionRequest applies one operator request to the intent.
type ProvisionRequest struct {
	Snapshot evidence.Digest
	Intent   *fabric.Intent
	Request  provision.Request
	// Fleet, when given, is checked for collisions and planned.
	Fleet *inventory.Fleet
	Now   time.Time
	// Change is the change record of the resulting plan.
	Change governance.Record
}

// ErrIntentChanged means the current intent no longer matches the revision
// that was read for the proposed change.
var ErrIntentChanged = errors.New("workflow: intent changed during planning")

// Provisioned is a changed intent and, with a fleet, its plan.
type Provisioned struct {
	Intent *fabric.Intent
	Result provision.Result
	// Bundle plans the affected observed switches; nil without a fleet.
	Bundle *Bundle
	// Unobserved are affected switches without evidence, such as a new
	// switch that needs its day-0 configuration.
	Unobserved []string
}

// Provision applies the request and, given a fleet, plans exactly the
// switches it affects, including the targeted removals it asks for.
func Provision(req ProvisionRequest) (*Provisioned, error) {
	return ProvisionContext(context.Background(), req)
}

// ProvisionContext applies the request and plans it under the caller's context.
func ProvisionContext(ctx context.Context, req ProvisionRequest) (*Provisioned, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var obs *provision.Observation
	if req.Fleet != nil {
		obs = provision.NewObservation(req.Fleet.Switches)
	}
	in, res, err := provision.Apply(req.Intent, req.Request, obs)
	if err != nil {
		return nil, err
	}
	out := &Provisioned{Intent: in, Result: res}
	if req.Fleet == nil {
		return out, nil
	}
	fleet := req.Fleet.WithIntent(in)
	present := make(map[string]bool, len(fleet.Switches))
	for _, sw := range fleet.Switches {
		if sw.Region != inventory.Unassigned {
			present[sw.Name] = true
		}
	}
	var required []string
	for _, name := range res.Affected {
		if !present[name] {
			out.Unobserved = append(out.Unobserved, name)
			// A newly declared switch has no prior running state. Existing
			// members are still required, including its uplink peers.
			if _, _, existed := req.Intent.Locate(name); !existed {
				continue
			}
		}
		required = append(required, name)
	}
	if len(out.Unobserved) > 0 && (len(res.Reset) > 0 || len(res.RemovedNetworks) > 0 || len(res.RemovedNeighbors) > 0) {
		return nil, fmt.Errorf("%w: cannot plan partial removal, missing observations for %s", provision.ErrNotFound, strings.Join(out.Unobserved, ", "))
	}
	if len(required) == 0 {
		return out, nil
	}
	out.Bundle, err = PlanContext(ctx, PlanRequest{
		Fleet: fleet, Snapshot: req.Snapshot, Switches: required, Extensions: res.Extensions, Reset: res.Reset, Networks: res.RemovedNetworks,
		Removed: res.RemovedNeighbors, Now: req.Now, Before: req.Intent, Change: req.Change,
	})
	return out, err
}

// SaveProvision compares the original intent bytes under an exclusive lock,
// backs them up and replaces the intent. A non-nil bundle stays unavailable
// to deployment until its intent has been committed and directory-synced.
func SaveProvision(ctx context.Context, intentPath, plans string, original []byte, in *fabric.Intent, b *Bundle) (path string, err error) {
	if b != nil {
		if err := b.RefusalError(); err != nil {
			return "", err
		}
	}
	intentPath, err = filepath.EvalSymlinks(intentPath)
	if err != nil {
		return "", fmt.Errorf("workflow: resolve intent: %w", err)
	}
	lock, err := disk.Lock(ctx, intentPath+".lock", 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("workflow: lock intent: %w", err)
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	current, _, err := disk.ReadFile(ctx, intentPath, 16<<20)
	if err != nil {
		return "", fmt.Errorf("workflow: read intent: %w", err)
	}
	if !bytes.Equal(current, original) {
		return "", ErrIntentChanged
	}
	body, err := fabric.EncodeIntent(in)
	if err != nil {
		return "", err
	}
	committed := false
	if b != nil && len(b.Items) > 0 {
		if !evidence.Digest(b.ID).Valid() || b.Intent != evidence.DigestOf(body) {
			return "", ErrTampered
		}
		parent, openErr := store.Open(plans)
		if openErr != nil {
			return "", fmt.Errorf("workflow: open plan directory: %w", openErr)
		}
		root := filepath.Join(parent.Root(), b.ID)
		if err := os.Mkdir(root, 0o700); err != nil {
			return "", fmt.Errorf("workflow: reserve plan directory: %w", err)
		}
		defer func() {
			if !committed {
				// This call exclusively reserved the new plan directory.
				err = errors.Join(err, os.RemoveAll(root))
			}
		}()
		if err := disk.SyncDir(parent.Root()); err != nil {
			return "", fmt.Errorf("workflow: sync plan directory: %w", err)
		}
		st, openErr := store.OpenExisting(root)
		if openErr != nil {
			return "", fmt.Errorf("workflow: open staged plan: %w", openErr)
		}
		if err := writeBundleManifest(ctx, st, b, pendingManifest); err != nil {
			return "", err
		}
		path = root
	}
	if _, err := disk.WriteFile(ctx, intentPath+".bak", current); err != nil {
		return "", fmt.Errorf("workflow: backup intent: %w", err)
	}
	receipt, err := disk.WriteFile(ctx, intentPath, body)
	committed = receipt.Committed
	if err != nil {
		return path, fmt.Errorf("workflow: persist intent (committed=%t, staged plan %q): %w", committed, path, err)
	}
	if path == "" {
		return "", nil
	}
	return path, publishProvision(path)
}

const pendingManifest = ".pending-manifest.json"

func publishProvision(dir string) error {
	if err := os.Rename(filepath.Join(dir, pendingManifest), filepath.Join(dir, manifestName)); err != nil {
		return fmt.Errorf("workflow: intent committed, publish the staged manifest %s: %w", filepath.Join(dir, pendingManifest), err)
	}
	if err := disk.SyncDir(dir); err != nil {
		return fmt.Errorf("workflow: intent committed and plan visible, plan directory sync failed for %s: %w", dir, err)
	}
	return nil
}
