package app

import (
	"time"

	op "github.com/gatework/netops/v2/operator"
)

// RouteReceipt carries a verified, per-device attempt. It does not assert
// that an old or failed query establishes a route's current reachability.
type RouteReceipt struct {
	Collection string    `json:"collection_id"`
	Device     string    `json:"device_id"`
	Region     string    `json:"region,omitempty"`
	VRF        string    `json:"vrf"`
	Status     string    `json:"status"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
	Stale      bool      `json:"stale"`
}

// ReceiptPage is the wire contract for the route receipt directory.
type ReceiptPage struct {
	EvidencePage
	Receipts []RouteReceipt `json:"receipts,omitempty"`
}

func (r *reader) receiptPage(found []RouteResult) error {
	if len(found) == 0 {
		r.gap(Gap{Code: "route_evidence_unavailable"})
	}
	// Unlike a pinned lookup, this directory can change between two pages.
	// Bind the cursor to each authorized attempt and its freshness state.
	r.keys = nil
	for _, v := range found {
		state := v.Status
		if v.Stale {
			state += "/stale"
		}
		r.keys = append(r.keys, v.DeviceKey, v.Collection, state)
		if v.Stale || v.Status == "incomplete" {
			r.gap(Gap{Code: "route_evidence_incomplete", Subject: r.deviceID(v.DeviceKey)})
		}
	}
	pos, err := r.position()
	if err != nil || pos > int64(len(found)) {
		return op.ErrArguments
	}
	end := min(int(pos)+r.limit, len(found))
	for _, v := range found[pos:end] {
		r.page.Receipts = append(r.page.Receipts, RouteReceipt{Collection: v.Collection, Device: r.deviceID(v.DeviceKey), Region: v.Region, VRF: v.VRF, Status: v.Status, Stale: v.Stale, ObservedAt: v.ObservedAt})
		if v.Status == "incomplete" || v.ObservedAt.IsZero() {
			continue
		}
		r.attachPoint(v)
		args := map[string]any{"environment": r.q.Environment, "collection_id": v.Collection, "ip": v.IP, "vrf": v.VRF}
		r.page.Actions = append(r.page.Actions, NextAction{Operation: "fabric.route.lookup", Arguments: args, Reason: "route_receipt", Permissions: []string{"read", "ip"}})
	}
	if end < len(found) {
		r.page.NextCursor = r.cursor(int64(end))
	}
	return nil
}
