package fleet

import (
	"slices"

	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
)

// CanRetryCollection restricts supplemental reads to a committed NX-OS
// attempt interrupted after a verified configuration. The caller must still
// authorize the pinned member against the current inventory before dialing.
func CanRetryCollection(r cache.Receipt) bool {
	if !r.BatchStored || r.Failure != failure.CodeTimeout && r.Failure != failure.CodeClosed {
		return false
	}
	cmds := interruptedCommands(&r)
	return len(cmds) != 0 && cmds[len(cmds)-1].Failure == r.Failure
}

// IndependentCommand identifies a successful command whose aggregate status
// was lowered solely by a different failed command. It can support read-only
// diagnostics. It does not upgrade the batch, a maintenance gate or a plan.
func IndependentCommand(r *cache.Receipt, command cache.CommandReceipt) bool {
	if command.Failure != "" || command.Identity != cache.IdentityMatched {
		return false
	}
	return slices.ContainsFunc(interruptedCommands(r), func(c cache.CommandReceipt) bool {
		return c.Command == command.Command && c.Failure == "" && c.Source == command.Source &&
			c.CollectionID == command.CollectionID && c.Digest == command.Digest && c.ObservedAt.Equal(command.ObservedAt)
	})
}

// The original commands dimension records physical order even on historical
// batches. Never infer a command-local failure from a degraded summary alone.
func interruptedCommands(r *cache.Receipt) []cache.CommandReceipt {
	if r == nil || r.Device.Platform != nxos.Platform || r.Source != cache.SourceCollected ||
		r.CloseFailure != "" || r.StorageFailure != "" || r.IdentityConflict() {
		return nil
	}
	var commands []cache.CommandReceipt
	for _, d := range r.Dimensions {
		if d.HasFallback() {
			return nil
		}
		if d.Dimension != "commands" {
			continue
		}
		if commands != nil || d.Source != cache.SourceCollected || d.Status != evidence.StatusPartial || len(d.Commands) < 2 {
			return nil
		}
		commands = d.Commands
	}
	if len(commands) == 0 || commands[0].Command != nxos.RunningConfig || commands[0].Failure != "" {
		return nil
	}
	var failed bool
	for i, c := range commands {
		if c.Source != cache.SourceCollected || c.Identity != cache.IdentityMatched ||
			c.CollectionID == "" || c.ObservedAt.IsZero() || !c.Digest.Valid() {
			return nil
		}
		if _, ok := nxos.Dimension(c.Command); !ok && !slices.Contains(nxos.RawCaptures(), c.Command) {
			return nil
		}
		if slices.ContainsFunc(commands[:i], func(p cache.CommandReceipt) bool { return p.Command == c.Command }) {
			return nil
		}
		if c.Failure == "" {
			continue
		}
		if !isolatedFailure(r.Failure, c, i == len(commands)-1) {
			return nil
		}
		failed = true
	}
	if !failed {
		return nil
	}
	return commands
}

func isolatedFailure(code failure.Code, c cache.CommandReceipt, last bool) bool {
	if c.Failure == failure.CodeRejected {
		// Unsupported supplemental probes can leave a synchronized
		// session and no device-level error. They are never retried.
		return code == c.Failure || code == "" && slices.Contains(nxos.RawCaptures(), c.Command)
	}
	return last && code == c.Failure && (code == failure.CodeClosed || code == failure.CodeTimeout)
}
