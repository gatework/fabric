package review

import (
	"fmt"
	"testing"

	"github.com/gatework/fabric/internal/rollout"
)

// BenchmarkDeploymentLookups models lease, wave and peer lookups for one plan.
func BenchmarkDeploymentLookups(b *testing.B) {
	for _, size := range []int{32, 1024} {
		bundle := Bundle{Items: make([]*Item, size)}
		names := make([]string, 0, 3*size)
		for i := range bundle.Items {
			name, peer := fmt.Sprintf("leaf-%04d", i), fmt.Sprintf("leaf-%04d", i^1)
			bundle.Items[i] = &Item{Member: rollout.Member{Name: name, VPCPeer: peer}}
			names = append(names, name, name, peer)
		}
		b.Run(fmt.Sprintf("switches=%d/linear", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				for _, name := range names {
					if _, ok := bundle.Item(name); !ok {
						b.Fatal(name)
					}
				}
			}
		})
		b.Run(fmt.Sprintf("switches=%d/indexed", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				items := bundle.IndexItems()
				for _, name := range names {
					if items[name] == nil {
						b.Fatal(name)
					}
				}
			}
		})
	}
}
