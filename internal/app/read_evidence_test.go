package app

import (
	"testing"

	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
)

func TestIncompleteReadRequiresCoherentPublications(t *testing.T) {
	t.Parallel()
	type row = batch.Result[fleet.Observation]
	sample := func(id string) row {
		f := cache.Freshness{Receipt: &cache.Receipt{Source: cache.SourceStored, Identity: cache.IdentityMatched}}
		return row{State: batch.StateSucceeded, Value: fleet.Observation{BatchID: id, Freshness: f}}
	}
	if incompleteRead([]row{sample("a")}) || incompleteRead([]row{sample("b"), sample("b")}) {
		t.Fatal("single device or coherent publication rejected")
	}
	legacy := sample("")
	legacy.Value.Freshness.Receipt.Identity = cache.IdentityUnavailable
	if incompleteRead([]row{legacy}) || !incompleteRead([]row{legacy, legacy}) {
		t.Fatal("unattested history must remain readable only in isolation")
	}
	stale, closed := sample("a"), sample("a")
	stale.Value.Freshness.Stale = []evidence.Dimension{"cdp"}
	closed.Value.Freshness.Receipt.CloseFailure = "timeout"
	for _, other := range []row{sample("b"), sample(""), stale, closed} {
		if !incompleteRead([]row{sample("a"), other}) {
			t.Fatalf("inconsistent evidence accepted: %+v", other)
		}
	}
}
