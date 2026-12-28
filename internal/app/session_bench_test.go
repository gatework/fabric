package app

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	nd "github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
)

// BenchmarkManagedReaders1000 measures the read kernel with twenty independent
// managed identities. HTTP, transport startup and fixture creation are excluded.
func BenchmarkManagedReaders1000(b *testing.B) {
	root := b.TempDir()
	at := time.Now().UTC().Add(-time.Minute)
	path := publish(b, root, "down", "Down", at, 1000, true)
	publish(b, root, "up", "Up", at.Add(time.Second), 1000, true)
	benchmarkManagedReaders(b, path, "")
}

func benchmarkManagedReaders(b *testing.B, path, rule string) {
	b.Helper()
	const clients = 20
	users := make([]context.Context, 0, clients)
	user := func(c op.Caller) context.Context {
		return (op.Operation{}).WithDeviceAuthorization(op.WithCaller(b.Context(), c), func(module string, d nd.Device) bool { return module == "fabric" && d.Site == "dc1" })
	}
	for i := range clients {
		id := fmt.Sprintf("operator-%d", i)
		c, err := op.ScopeCaller(op.Caller{Actor: id, TokenID: id, Managed: true, Environment: "lab", PolicyDigest: "dc1"}, bytes.Repeat([]byte{5}, 32))
		if err != nil {
			b.Fatal(err)
		}
		users = append(users, user(c))
	}
	for _, tc := range []struct {
		name string
		q    InsightRequest
	}{
		{"risk.list", InsightRequest{Environment: "lab", Collection: "down", Rule: rule}},
		{"risk.compare", InsightRequest{Environment: "lab", Before: evaluationID("down", rules), After: evaluationID("up", rules), Rule: rule}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var durations []time.Duration
			var times [clients]time.Duration
			var ids [clients]string
			var size [clients]int
			minimum := 20
			if rule != "" {
				// A pair of complete port assessments carries ten references.
				// The 48 KiB response budget can shorten the default page.
				minimum = 10
			}
			for b.Loop() {
				var wg sync.WaitGroup
				for i, ctx := range users {
					wg.Go(func() {
						begin := time.Now()
						page, err := ReadInsight(ctx, path, tc.name, tc.q)
						times[i] = time.Since(begin)
						size[i] = len(page.Findings)
						if err != nil || size[i] < minimum || size[i] > 20 || page.NextCursor == "" {
							b.Errorf("invalid page, size=%d, err=%v", len(page.Findings), err)
							return
						}
						if rule != "" {
							checkCapacityFindings(b, tc.name, page)
						}
						ids[i] = page.Findings[0].Subject.ID
					})
				}
				wg.Wait()
				slices.Sort(ids[:])
				if len(slices.Compact(ids[:])) != clients {
					b.Fatal("caller scopes collided")
				}
				durations = append(durations, times[:]...)
			}
			slices.Sort(durations)
			b.ReportMetric(float64(slices.Min(size[:])), "rows/page")
			b.ReportMetric(float64(durations[(95*len(durations)-1)/100])/float64(time.Millisecond), "ms/p95")
		})
	}
}

func TestConcurrentAuthorizedQueries(t *testing.T) {
	t.Parallel()
	path := publish(t, t.TempDir(), "shared", "Down", time.Now().UTC().Add(-time.Minute), 12, true)
	var wg sync.WaitGroup
	for i := range 12 {
		name := fmt.Sprintf("leaf-%d", i)
		c, err := op.ScopeCaller(op.Caller{Actor: name, TokenID: name, Managed: true, Environment: "lab", PolicyDigest: "per-device", Fields: map[string]bool{"ip": i%2 == 0}}, bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		ctx := (op.Operation{}).WithDeviceAuthorization(op.WithCaller(t.Context(), c), func(module string, d nd.Device) bool {
			return module == "fabric" && d.ID == name
		})
		wg.Go(func() {
			p, err := ReadInsight(ctx, path, "risk.list", InsightRequest{Environment: "lab", Collection: "shared"})
			if err != nil || len(p.Findings) != 1 || len(p.Evidence) != 1 || p.GapCount != 11 || (p.Findings[0].Subject.Name != "") != (i%2 == 0) {
				t.Errorf("invalid projection %d: %d findings, %d gaps, error %v", i, len(p.Findings), p.GapCount, err)
				return
			}
			for _, gap := range p.Gaps {
				if gap.Subject != p.Findings[0].Subject.Scope.Device {
					t.Errorf("scope mismatch for %d", i)
				}
			}
		})
	}
	wg.Wait()
}
