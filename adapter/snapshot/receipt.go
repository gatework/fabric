package snapshot

import (
	"context"
	"errors"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// assessReceipt distinguishes command transport success from parsed coverage.
// A feature proved absent cites the configuration that established its absence.
func assessReceipt(ctx context.Context, d ndevice.Device, c capture.Capture, source cache.Source, err error) (cache.Receipt, error) {
	probes := ops.ProbeTable{}
	for _, p := range nxos.Probes() {
		probes[p.Dimension] = p.Command
	}
	if err == nil {
		if failed := c.Failures(); len(failed) > 0 {
			err = failure.New(failed[0].Failure, "snapshot command")
		}
	}
	receipt := ops.Receipt(d, probes, device.Dimensions(), c, source, err)
	sw := nxos.Assemble(ctx, device.Identity{Mgmt: d.Mgmt}, nxos.Outputs(ctx, c))
	configCmd := probes[device.DimConfig]
	for i := range receipt.Dimensions {
		dim := &receipt.Dimensions[i]
		cmd := probes[dim.Dimension]
		if _, present := c.Output(cmd); !present && sw.Configured() && nxos.Absent(sw.Config, dim.Dimension) {
			o, _ := c.Answer(configCmd)
			dim.Status, dim.ObservedAt, dim.Source = evidence.StatusComplete, o.RecordedAt, source
			dim.Commands = []cache.CommandReceipt{{Command: configCmd, ObservedAt: o.RecordedAt, Source: source}}
			continue
		}
		if dim.Status.Complete() {
			dim.Status = sw.Coverage.Status(dim.Dimension)
		}
		if !dim.Status.Complete() {
			if !dim.Status.Usable() {
				dim.Source = cache.SourceUnavailable
			}
			if err == nil {
				err = failure.New(failure.CodeIncomplete, "fabric observation")
			}
		}
	}
	return receipt, err
}

// StoreCapture assesses the NX-OS observations and stores original command results
// atomically. Both collection and import retain failed and partial command receipts.
func StoreCapture(ctx context.Context, root string, d ndevice.Device, c capture.Capture, source cache.Source, observationErr error) (DeviceReceipt, error) {
	c.Host = d.Mgmt
	rec, err := assessReceipt(ctx, d, c, source, observationErr)
	r := DeviceReceipt{Mgmt: d.Mgmt.String(), Receipt: rec}
	for _, o := range c.Outputs {
		if o.OK() {
			r.Commands++
		}
	}
	if !c.Empty() {
		if saveErr := Write(ctx, root, c); saveErr != nil {
			err = errors.Join(failure.Wrap(failure.CodeStorage, "save snapshot", saveErr), err)
		} else {
			r.Stored = true
		}
	}
	if err != nil {
		r.Failure = failure.Primary(err)
		r.Error = string(r.Failure)
	}
	if r.Commands == 0 || !r.Stored {
		r.Source = cache.SourceUnavailable
	}
	return r, err
}
