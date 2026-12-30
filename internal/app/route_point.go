package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/environment"
)

// routePoint freezes the logical area independently of the inventory Site
// used by authorization. The receipt binds the mapping to one device/view.
type routePoint struct {
	Version   int    `json:"version"`
	Region    string `json:"region"`
	Name      string `json:"name,omitempty"`
	DeviceKey string `json:"device_key"`
}

func (p routePoint) matches(q RouteQuery, d nd.Device) bool {
	if p.Version == 0 {
		return q.Matches(d)
	}
	if d.Platform != nxos.Platform || p.DeviceKey != cache.DeviceKey(d, d.Labels["view"]) || q.Region != "" && q.Region != p.Region {
		return false
	}
	if q.Allow != nil && !q.Allow(d.Clone()) {
		return false
	}
	q.Region, q.Allow = "", nil
	return q.Matches(d) || p.Name != "" && q.Switch == p.Name
}

// SelectPoint binds a unique target once, before preview or collection.
// No intent means legacy inventory Site selection. With intent, never use
// the physical Site to match an undeclared or conflicting identity.
func (q *RouteQuery) SelectPoint(in *fabric.Intent, all []nd.Device) (nd.Device, string, bool) {
	q.point = routePoint{}
	type placement struct {
		region string
		sw     *fabric.Switch
	}
	byAddress := map[netip.Addr]placement{}
	if in != nil {
		for _, r := range in.Regions {
			for _, s := range r.Switches {
				if _, exists := byAddress[s.Mgmt.Addr]; exists {
					return nd.Device{}, "", false
				}
				byAddress[s.Mgmt.Addr] = placement{r.Name, s}
			}
		}
	}
	var selected nd.Device
	var binding routePoint
	var area string
	for _, d := range all {
		if d.Platform != nxos.Platform {
			continue
		}
		var p routePoint
		if in != nil {
			p = routePoint{Version: 1, Region: fleet.Unassigned, DeviceKey: cache.DeviceKey(d, d.Labels["view"])}
			if loc, ok := byAddress[d.Mgmt]; ok {
				if !loc.sw.MatchesHostname(d.Name) {
					continue
				}
				p.Region, p.Name = loc.region, loc.sw.Name
			}
		}
		if !p.matches(*q, d) {
			continue
		}
		if selected.Mgmt.IsValid() {
			return nd.Device{}, "", false
		}
		selected, binding, area = d, p, d.Site
		if in != nil {
			area = p.Region
		}
	}
	q.point = binding
	return selected, area, selected.Mgmt.IsValid()
}

func readRoutePoint(ctx context.Context, db *sql.DB, ref environment.CollectionRef, key string) (routePoint, error) {
	data, err := environment.ReadProjectionInView(ctx, db, ref, key)
	if errors.Is(err, sql.ErrNoRows) {
		return routePoint{}, nil
	}
	if err != nil {
		return routePoint{}, err
	}
	var p routePoint
	if json.Unmarshal(data, &p) != nil || p.Version != 1 || p.Region == "" || p.DeviceKey != key {
		return routePoint{}, environment.ErrReplayUnavailable
	}
	return p, nil
}
