package app

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// CollectionComplete verifies a pinned collection against the requested
// dimensions. A missing conditional probe is covered only when this member's
// verified configuration proves the feature absent. No new reads are made.
func CollectionComplete(ctx context.Context, m environment.VerifiedMember, dimensions []string) bool {
	r := &m.Receipt
	if ctx.Err() != nil || m.Device.Platform != nxos.Platform || !r.BatchStored || r.Failure != "" ||
		r.StorageFailure != "" || r.CloseFailure != "" || r.Identity != cache.IdentityMatched ||
		r.IdentityConflict() || !r.Source.Available() || r.Source == cache.SourceFallback ||
		len(m.Capture.Outputs) != len(m.Proofs) || m.Capture.Host != m.Device.Mgmt ||
		cache.DeviceKey(m.Device, m.Device.Labels["view"]) != r.DeviceKey() {
		return false
	}
	for _, d := range r.Dimensions {
		if !d.Status.Complete() || d.Identity != cache.IdentityMatched || !d.Source.Available() || d.HasFallback() {
			return false
		}
	}
	var sw device.Switch
	seen := make(map[evidence.Dimension]bool)
	for i, o := range m.Capture.Outputs {
		dim, ok := nxos.Dimension(o.Command)
		if !ok {
			continue
		}
		c := m.Proofs[i]
		if seen[dim] || !nxos.UsableOutput(o) || c.Command != o.Command || c.Identity != cache.IdentityMatched ||
			c.CollectionID == "" || c.CollectionID != o.CollectionID || c.Identity != o.Identity ||
			!c.ObservedAt.Equal(o.RecordedAt) || !c.Digest.Valid() || c.Failure != "" ||
			!c.Source.Available() || c.Source == cache.SourceFallback ||
			!ModelCoverage(*r, dim, o.Command).Complete() {
			return false
		}
		seen[dim] = true
		if dim == device.DimConfig {
			if c.Digest != o.Digest() {
				return false
			}
			nxos.Observe(ctx, &sw, dim, nxos.Text(ctx, o))
		}
	}
	if ctx.Err() != nil || !sw.Configured() || !collectionIdentity(sw.Config, m.Device.Name, m.Device.Mgmt) {
		return false
	}
	if len(dimensions) == 0 || slices.Equal(dimensions, []string{"all"}) {
		dimensions = nil
		for _, dim := range device.Dimensions() {
			dimensions = append(dimensions, string(dim))
		}
	}
	for _, name := range dimensions {
		d := evidence.Dimension(name)
		if !seen[d] && !nxos.Absent(sw.Config, d) {
			return false
		}
	}
	return true
}

// Loopback transports are useful for local simulations. Unlike a routable
// inventory address, loopback must be explicit on the management interface.
func collectionIdentity(cfg *device.Config, name string, addr netip.Addr) bool {
	if !addr.IsLoopback() {
		return cfg.MatchesIdentity(name, addr)
	}
	if name == "" || !strings.EqualFold(cfg.Hostname, name) || addr.Zone() != "" {
		return false
	}
	for _, port := range cfg.Interfaces {
		if port.Kind != device.KindMgmt {
			continue
		}
		for _, a := range port.Addresses {
			if a.Addr().Unmap() == addr.Unmap() {
				return true
			}
		}
	}
	return false
}

// ModelCoverage requires every receipt for the selected probe to agree.
// Conditional runs attest issued probes under "commands". Newer producers
// also attest some tables separately. Both must agree on the selected probe.
func ModelCoverage(receipt cache.Receipt, dim evidence.Dimension, command string) evidence.Status {
	seen := make(map[evidence.Dimension]bool)
	status := evidence.StatusComplete
	for _, d := range receipt.Dimensions {
		if d.Dimension != dim && d.Dimension != "commands" {
			continue
		}
		if seen[d.Dimension] || !d.Status.Usable() || !d.Source.Available() {
			return evidence.StatusFailed
		}
		seen[d.Dimension] = true
		status = evidence.Worse(status, d.Status)
		if d.Dimension == dim || len(d.Commands) == 1 {
			if !d.MatchesCommand(command) {
				return evidence.StatusFailed
			}
			continue
		}
		found := false
		for _, c := range d.Commands {
			if c.Command != command {
				continue
			}
			if found || c.Digest == "" {
				return evidence.StatusFailed
			}
			found = true
		}
		if !found {
			return evidence.StatusNotRequested
		}
	}
	if len(seen) == 0 {
		return evidence.StatusNotRequested
	}
	return status
}

// VerifiedDimension applies the diagnostic proof policy to an independently
// decoded public model. It cannot be used to approve maintenance or changes.
func VerifiedDimension(m *environment.Member, sw *device.Switch, proofs []cache.CommandReceipt, dim evidence.Dimension) bool {
	if proofs == nil {
		var err error
		proofs, err = environment.MatchCommands(m.Receipt, m.Capture)
		if err != nil {
			return false
		}
	}
	proof, _ := commandProofForRead(m, sw, proofs, dim, true)
	return proof.quality == "complete"
}
