package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/hanlinai/trajrl-cli/internal/proto"
)

func TestPBTOneRowForEachSizeHoweverManyMachines(t *testing.T) {
	shapes := [][2]int{{1, 2}, {2, 4}, {4, 8}, {8, 16}}
	rapid.Check(t, func(t *rapid.T) {
		cent := func(v, m int) float64 { return float64(v) / 100 }
		var sizes, offers []offer
		n := rapid.IntRange(1, 4).Draw(t, "sizes")
		for i, s := range shapes[:n] {
			p := cent(s[0], s[1])
			sizes = append(sizes, offer{Name: []string{"small", "medium", "large", "xl"}[i], VCPUs: s[0], MemoryGiB: s[1], PerHour: &p})
		}
		if rapid.Bool().Draw(t, "a GPU size") {
			sizes = append(sizes, offer{Name: "rtx5090x8", VCPUs: 100, MemoryGiB: 400, GPUs: 8})
		}
		for i := range rapid.IntRange(0, 8).Draw(t, "offers") {
			free := rapid.IntRange(0, 2).Draw(t, "free")
			s := rapid.SampledFrom(shapes).Draw(t, "shape")
			disk := rapid.IntRange(16, 40).Draw(t, "disk")
			p := cent(s[0], s[1])
			o := offer{ID: fmt.Sprintf("m-%d:%s", i, proto.ShapeName(s[0], s[1])), Machine: fmt.Sprint("m-", i), VCPUs: s[0], MemoryGiB: s[1], Free: &free, DiskGiB: disk, MaxDiskGiB: disk + rapid.SampledFrom([]int{0, 0, 20}).Draw(t, "room"), PerHour: &p, Currency: "USD"}
			if rapid.IntRange(0, 4).Draw(t, "gpu") == 0 {
				o.GPUs, o.VCPUs, o.MemoryGiB = 8, 100, 400
			}
			if rapid.IntRange(0, 5).Draw(t, "old") == 0 {
				o.Free = nil
			}
			if rapid.Bool().Draw(t, "says what fits") {
				o.Fits = []string{}
				for _, z := range shapes {
					if (z[0] < o.VCPUs || z[1] < o.MemoryGiB) && rapid.Bool().Draw(t, "fits") {
						o.Fits = append(o.Fits, proto.ShapeName(z[0], z[1]))
					}
				}
			}
			offers = append(offers, o)
		}
		ask := 0
		if rapid.Bool().Draw(t, "--disk") {
			ask = rapid.IntRange(14, 64).Draw(t, "asked")
		}
		cpu, gpu, gpuFree := sizesToPick(sizes, offers, ask)
		rows := sizeRows(cpu, gpu, gpuFree, ask)
		anyGPU, freeGPU := false, false
		for _, o := range offers {
			if o.GPUs > 0 {
				anyGPU = true
				freeGPU = freeGPU || o.free()
			}
		}
		want := n
		if anyGPU {
			want++
			if last := rows[len(rows)-1]; last.Cells[0] != "GPU machine" || last.Free != freeGPU {
				t.Fatalf("the GPU row %+v, free %v", last, freeGPU)
			}
		}
		if len(rows) != want {
			t.Fatalf("%d rows for %d sizes, GPUs %v", len(rows), n, anyGPU)
		}
		for i, s := range shapes[:n] {
			r := rows[i]
			holds, exact, least := false, false, 0
			for _, pass := range []bool{true, false} {
				for _, o := range offers {
					same := o.VCPUs == s[0] && o.MemoryGiB == s[1]
					if ask != 0 && ask != o.DiskGiB && (o.MaxDiskGiB == o.DiskGiB || ask > o.MaxDiskGiB) {
						continue
					}
					if o.GPUs > 0 || !o.free() || o.VCPUs < s[0] || o.MemoryGiB < s[1] || same != pass || !pass && exact {
						continue
					}
					if !same && o.Fits != nil && !slices.Contains(o.Fits, proto.ShapeName(s[0], s[1])) {
						continue
					}
					holds, exact = true, exact || same
					if least == 0 || o.DiskGiB < least {
						least = o.DiskGiB
					}
				}
			}
			if r.Free != holds || cpu[i].Name != proto.ShapeName(s[0], s[1]) || r.Cells[0] != cpu[i].Name {
				t.Fatalf("%v: %+v, a machine holds it: %v", s, r, holds)
			}
			if !holds {
				if ask == 0 && r.Cells[4] != "none free" || ask != 0 && !strings.Contains(r.Cells[4], fmt.Sprint("none with ", ask)) {
					t.Fatalf("%v is taken and shows %q", s, r.Cells[4])
				}
				continue
			}
			if cpu[i].DiskGiB != least || !strings.Contains(r.Cells[3], fmt.Sprint(least)) {
				t.Fatalf("%v promises a disk of %q, the least is %d", s, r.Cells[3], least)
			}
			note := diskNote([]string{"new", "web"}, cpu[i])
			if ask != 0 {
				note = diskNote([]string{"new", "web", "--disk", fmt.Sprint(ask)}, cpu[i])
			}
			if strings.Contains(note, "machine's own") || !strings.Contains(note, fmt.Sprint(max(ask, least*(1-min(ask, 1))))) {
				t.Fatalf("%v, asked for %d, least %d: the page says %q", s, ask, least, note)
			}
			if r.Cells[4] != money("USD", cent(s[0], s[1])) {
				t.Fatalf("%v at %q", s, r.Cells[4])
			}
		}
	})
}
