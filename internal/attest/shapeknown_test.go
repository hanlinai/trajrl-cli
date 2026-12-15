package attest

import (
	"math/rand/v2"
	"sync"
	"testing"
)

func resetShapesKnown() {
	shapesKnown.Clear()
	shapesCached.Store(0)
}

func TestShapeKnownMatchesFresh(t *testing.T) {
	resetShapesKnown()
	t.Cleanup(resetShapesKnown)
	most := ShapeMaxVCPUs("rev17")
	if most < 2 {
		t.Fatalf("rev17 fits %d vCPUs", most)
	}
	bigMem := int((shapeEnvs["rev17"].windowMax-shapeRAM64Start+shapeRAM32End)>>30) + 1
	r := rand.New(rand.NewPCG(17, 18))
	pick := func() (int, int) {
		v := []int{r.IntN(4) - 2, 1 + r.IntN(64), most - 2 + r.IntN(5), r.IntN(4 * most)}[r.IntN(4)]
		m := []int{r.IntN(4) - 2, 1 + r.IntN(512), bigMem - 3 + r.IntN(6)}[r.IntN(3)]
		return v, m
	}
	var wg sync.WaitGroup
	for w := range 8 {
		seed := uint64(w)
		wg.Go(func() {
			r := rand.New(rand.NewPCG(seed, 99))
			for range 400 {
				v := []int{r.IntN(4) - 2, 1 + r.IntN(64), most - 2 + r.IntN(5)}[r.IntN(3)]
				m := []int{r.IntN(4) - 2, 1 + r.IntN(512), bigMem - 3 + r.IntN(6)}[r.IntN(3)]
				if got, want := ShapeKnown(v, m), shapeFits(v, m); got != want {
					t.Errorf("concurrent ShapeKnown(%d, %d) = %v, fresh %v", v, m, got, want)
				}
			}
		})
	}
	wg.Wait()
	yes, no := 0, 0
	for range 3000 {
		v, m := pick()
		want := shapeFits(v, m)
		for range 2 {
			if got := ShapeKnown(v, m); got != want {
				t.Fatalf("ShapeKnown(%d, %d) = %v, fresh %v", v, m, got, want)
			}
		}
		if want {
			yes++
		} else {
			no++
		}
	}
	if yes < 300 || no < 300 {
		t.Fatalf("inputs not mixed: %d known, %d not", yes, no)
	}
	for _, c := range []struct {
		v, m int
		want bool
	}{{most, 4, true}, {most + 1, 4, false}, {2, bigMem - 1, true}, {2, bigMem, false}, {2, 4, true}, {0, 4, false}, {2, 0, false}} {
		if got := ShapeKnown(c.v, c.m); got != c.want || shapeFits(c.v, c.m) != c.want {
			t.Errorf("ShapeKnown(%d, %d) = %v, want %v", c.v, c.m, got, c.want)
		}
	}
}

func TestShapeKnownCacheBounded(t *testing.T) {
	resetShapesKnown()
	t.Cleanup(resetShapesKnown)
	for v := range shapesCacheMax + 200 {
		ShapeKnown(-v, 4)
	}
	n := 0
	shapesKnown.Range(func(any, any) bool { n++; return true })
	if n > shapesCacheMax {
		t.Fatalf("%d shapes cached, at most %d", n, shapesCacheMax)
	}
	if !ShapeKnown(2, 4) || ShapeKnown(-1, 4) {
		t.Fatal("full cache answers wrong")
	}
}

func BenchmarkShapeKnown(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		ShapeKnown(2, 4)
		ShapeKnown(4, 8)
	}
}
