package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/check"
	"github.com/gatework/netops/v2/store/environment"
)

// BenchmarkCapacityReaders1000 times the same two read paths with six
// dimensions per device, including a four-dependency port assessment.
// Publication and historical verification run once, outside the read timer.
func BenchmarkCapacityReaders1000(b *testing.B) {
	path := publishCapacity(b, 1000)
	benchmarkManagedReaders(b, path, string(check.RuleSwitchScale))
}

func TestCapacityReaderEvidence(t *testing.T) {
	t.Parallel()
	const devices = 12
	path := publishCapacity(t, devices)
	q := InsightRequest{Rule: string(check.RuleSwitchScale)}
	for _, action := range []string{"risk.list", "risk.compare"} {
		if action == "risk.list" {
			q.Collection = "down"
		} else {
			q.Collection = ""
			q.Before = evaluationID("down", rules)
			q.After = evaluationID("up", rules)
		}
		found := map[string]bool{}
		for {
			page := domainQuery(t, path, action, q)
			checkCapacityFindings(t, action, page)
			for _, f := range page.Findings {
				if found[f.Subject.ID] {
					t.Fatalf("duplicate capacity result on %s", action)
				}
				found[f.Subject.ID] = true
			}
			if page.NextCursor == "" {
				break
			}
			if len(page.Findings) == 0 || page.NextCursor == q.Cursor {
				t.Fatal("cursor did not advance")
			}
			q.Cursor = page.NextCursor
		}
		if len(found) != devices {
			t.Fatalf("%s returned %d of %d subjects", action, len(found), devices)
		}
		q.Cursor = ""
	}
}

func checkCapacityFindings(tb testing.TB, action string, page Insight) {
	tb.Helper()
	for _, f := range page.Findings {
		if f.Subject.Name != "ports" || f.Rule != string(check.RuleSwitchScale) {
			tb.Errorf("unexpected capacity outcome %+v", f)
		}
		switch action {
		case "risk.list":
			if f.Verdict != "fail" || len(f.EvidenceIDs) != 5 {
				tb.Errorf("missing capacity evidence %+v", f)
			}
		case "risk.compare":
			if f.Transition != "resolved" || len(f.EvidenceIDs) != 10 {
				tb.Errorf("unproven capacity recovery %+v", f)
			}
		}
	}
}

func publishCapacity(tb testing.TB, count int) string {
	tb.Helper()
	start := time.Now().UTC().Add(-time.Minute)
	root := tb.TempDir()
	tables := []domainTable{
		{device.DimConfig, ""},
		{device.DimInterfaces, ""},
		{device.DimCDP, domainRead(tb, "cdp.txt")},
		{device.DimMACs, domainRead(tb, "macs.txt")},
		{device.DimPortChannels, domainRead(tb, "port_channels.txt")},
		{device.DimNVEPeers, domainRead(tb, "nve_peers.txt")},
	}
	var path string
	for i, batch := range []string{"down", "up"} {
		at := start.Add(time.Duration(i) * time.Second)
		ports := domainRead(tb, "interfaces.txt")
		if i == 0 {
			ports = strings.Replace(ports, "down    XCVR not inserted", "up      none             ", 1)
		}
		tables[1].body = ports
		members := make([]environment.Member, count)
		begin := time.Now()
		for n := range count {
			tables[0].body = fmt.Sprintf("hostname DC1-LEF%02d\ninterface Ethernet1/3\ninterface nve1\n", n+1)
			members[n] = domainMember(tb, n+1, at, tables...)
		}
		path = domainPublish(tb, root, batch, at, members...)
		published := time.Now()
		scan, err := ScanRisk(tb.Context(), path, "lab", batch, true)
		if err != nil || i == 1 && scan.Recovered != count {
			tb.Fatalf("capacity scan %+v, %v", scan, err)
		}
		tb.Logf("%d devices, %s: publish %v, scan with verification %v, recoveries %d", count, batch, published.Sub(begin), time.Since(published), scan.Recovered)
	}
	return path
}
