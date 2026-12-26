package synth_test

import (
	"sync"
	"testing"

	"github.com/gatework/fabric/internal/assure"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/internal/synth"
)

var (
	thousandOnce sync.Once
	thousand     *synth.Fleet
	thousandDir  string
	errThousand  error
)

// fleet1000 generates and writes the 1000-switch snapshot once per run.
func fleet1000(b *testing.B) (*synth.Fleet, string) {
	b.Helper()
	thousandOnce.Do(func() {
		thousand = synth.Generate(synth.Thousand())
		thousandDir, errThousand = mkdirTemp()
		if errThousand == nil {
			errThousand = thousand.Write(thousandDir)
		}
	})
	if errThousand != nil {
		b.Fatal(errThousand)
	}
	return thousand, thousandDir
}

func BenchmarkLoadSnapshot1000(b *testing.B) {
	f, dir := fleet1000(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := inventory.LoadSnapshot(b.Context(), dir, f.Intent, inventory.LoadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoadConfig1000(b *testing.B) {
	f, dir := fleet1000(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := inventory.LoadSnapshot(b.Context(), dir, f.Intent, inventory.LoadOptions{Dimensions: inventory.ConfigOnly()}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheck1000(b *testing.B) {
	f, dir := fleet1000(b)
	fleet, err := inventory.LoadSnapshot(b.Context(), dir, f.Intent, inventory.LoadOptions{})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		rep, err := assure.Check(b.Context(), assure.CheckRequest{Fleet: fleet})
		if err != nil || len(rep.Switches) != len(fleet.Switches) {
			b.Fatalf("assessed %d of %d switches: %v", len(rep.Switches), len(fleet.Switches), err)
		}
	}
}

func BenchmarkPlan1000(b *testing.B) {
	f, dir := fleet1000(b)
	fleet, err := inventory.LoadSnapshot(b.Context(), dir, f.Intent, inventory.LoadOptions{})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		bundle, err := review.PlanContext(b.Context(), review.PlanRequest{Fleet: fleet})
		if err != nil {
			b.Fatal(err)
		}
		if bundle.Unchanged != len(fleet.Switches) || len(bundle.Refused)+len(bundle.Items) != 0 {
			b.Fatalf("unchanged=%d, refused=%d, planned=%d", bundle.Unchanged, len(bundle.Refused), len(bundle.Items))
		}
	}
}
