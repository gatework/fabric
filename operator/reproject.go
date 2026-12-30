package operator

import (
	"context"
	"net/netip"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/observation"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	wire "github.com/gatework/netparse/observation"
)

type projectedRow struct {
	VNI        int        `json:"vni,omitempty"`
	VLAN       int        `json:"vlan,omitempty"`
	Up         *bool      `json:"up,omitempty"`
	Peer       netip.Addr `json:"peer,omitzero"`
	IP         netip.Addr `json:"ip,omitzero"`
	MAC        string     `json:"mac,omitempty"`
	Interface  string     `json:"interface,omitempty"`
	RemoteVTEP netip.Addr `json:"remote_vtep,omitzero"`
}

// Only public fields of the in-memory projection may cross the operator boundary.
func reprojectOperation(s scope) op.Operation {
	return replay.Reproject("fabric", "从固定批次的原始回执在内存重建网络观测，分页读取网段、地址绑定或对端。", s.environment, s.bound, "fabric.observation/1", []string{"segments", "bindings", "peers"}, reproject)
}

func reproject(ctx context.Context, req replay.Request) (replay.Page[projectedRow], error) {
	var page replay.Page[projectedRow]
	if platform := req.Member.Device.Platform; platform != "nxos" && platform != "cisco_nxos" {
		page.Gaps = []string{"unsupported_platform"}
		return page, nil
	}
	p, sw, err := observation.ProjectSwitch(ctx, req.Member.Capture)
	if err != nil {
		return page, err
	}
	steps, ok := wire.ReceiptSteps(&req.Member.Receipt, req.Proofs())
	if !ok || p.ValidateContext(ctx, req.Member.Capture.Host, steps) != nil {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		page.Gaps = []string{"projection_unverified"}
		return page, nil
	}
	for _, n := range p.Positions() {
		if id, ok := req.Reference(n); ok {
			page.Evidence = append(page.Evidence, id)
		}
	}
	if !p.Complete {
		page.Gaps = append(page.Gaps, "projection_incomplete")
	}
	switch req.Table {
	case "segments":
		for _, v := range p.Snapshot.Segments {
			if err := ctx.Err(); err != nil {
				return replay.Page[projectedRow]{}, err
			}
			row := projectedRow{VNI: v.VNI, VLAN: v.VLAN}
			switch v.State {
			case "Up":
				row.Up = new(true)
			case "Down":
				row.Up = new(false)
			}
			page.Add(req, row)
		}
	case "bindings":
		if err := projectBindings(ctx, req, p.Snapshot.Bindings, sw, &page); err != nil {
			return replay.Page[projectedRow]{}, err
		}
	case "peers":
		for _, p := range p.Snapshot.Peers {
			if err := ctx.Err(); err != nil {
				return replay.Page[projectedRow]{}, err
			}
			page.Add(req, projectedRow{Peer: p.Address, Up: new(p.State == "Up")})
		}
	}
	return page, nil
}

func projectBindings(ctx context.Context, req replay.Request, bindings []wire.Binding, sw *device.Switch, page *replay.Page[projectedRow]) error {
	// The parser now drops malformed route rows before projection. Keep
	// the same public diagnostic for callers reviewing the surviving rows.
	rejected := false
	for _, dim := range []evidence.Dimension{device.DimL2Routes, device.DimMACIPs} {
		for _, issue := range sw.Issues[dim] {
			if issue.Code == nxos.IssueUnparsedLine {
				rejected = true
			}
		}
	}
	for _, v := range bindings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if v.Port != "" && !nxos.ValidRoutePort(v.Port) {
			rejected = true
			continue
		}
		page.Add(req, projectedRow{VNI: v.VNI, VLAN: v.VLAN, MAC: v.MAC, IP: v.IP, Interface: v.Port, RemoteVTEP: v.Remote})
	}
	if rejected {
		page.Gaps = append(page.Gaps, "invalid_table_row")
	}

	return nil
}
