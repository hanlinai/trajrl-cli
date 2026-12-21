package attest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"
)

type pbtShapeResult struct {
	Err   string `json:"err,omitempty"`
	MR    string `json:"mr,omitempty"`
	HOB   int    `json:"hob,omitempty"`
	RAM   uint64 `json:"ram,omitempty"`
	Known bool   `json:"known,omitempty"`
}

func TestPBTShapeChild(t *testing.T) {
	arg := os.Getenv("PBT_SHAPE_CHILD")
	if arg == "" {
		t.Skip("run by the shape properties, in a process of its own with an address-space limit")
	}
	var env string
	var v, m int
	f := strings.Split(arg, ",")
	env = f[0]
	fmt.Sscan(f[1], &v)
	fmt.Sscan(f[2], &m)
	lim := syscall.Rlimit{Cur: 2 << 30, Max: 2 << 30}
	if err := syscall.Setrlimit(syscall.RLIMIT_AS, &lim); err != nil {
		t.Fatal(err)
	}
	var r pbtShapeResult
	mr, err := ShapeRTMR0(env, v, m)
	if err != nil {
		r.Err = err.Error()
	} else {
		r.MR = hex.EncodeToString(mr)
		hob, _ := shapeHOB(env, v, m)
		r.HOB = len(hob)
		for _, x := range shapeResources(shapeEnvs[env], m) {
			r.RAM += x.size
		}
	}
	r.Known = ShapeKnown(v, m)
	b, _ := json.Marshal(r)
	fmt.Printf("PBT-SHAPE %s\n", b)
}

func pbtShape(env string, v, m int) (*pbtShapeResult, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPBTShapeChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), fmt.Sprintf("PBT_SHAPE_CHILD=%s,%d,%d", env, v, m))
	out, err := cmd.CombinedOutput()
	for _, l := range strings.Split(string(out), "\n") {
		if j, ok := strings.CutPrefix(l, "PBT-SHAPE "); ok {
			var r pbtShapeResult
			if json.Unmarshal([]byte(j), &r) == nil {
				return &r, ""
			}
		}
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	if ctx.Err() != nil {
		return nil, "did not return within 3 seconds"
	}
	return nil, fmt.Sprintf("did not return: the process ended with %v under a 2 GiB address-space limit (%.120s)", err, first)
}

func TestPBTShapeAnyNumbers(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		vcpus := rapid.OneOf(rapid.IntRange(-3, 300), rapid.IntRange(1, 5000)).Draw(rt, "vcpus")
		mem := rapid.OneOf(rapid.IntRange(-3, 2048), rapid.Int(), rapid.IntRange(1<<33, 1<<35), rapid.SampledFrom([]int{1 << 33, 1<<34 - 1, 1 << 34, 1<<34 + 4, 1 << 40, 1<<63 - 1, 131071, 131072})).Draw(rt, "memoryGiB")
		env := rapid.SampledFrom([]string{"rev17", "rev17", "rev17", "", "rev16", "rev17/.."}).Draw(rt, "env")
		r, died := pbtShape(env, vcpus, mem)
		if r == nil {
			rt.Fatalf("ShapeRTMR0(%q, %d, %d) / ShapeKnown(%d, %d) %s", env, vcpus, mem, vcpus, mem, died)
		}
		if r.Err == "" {
			if len(r.MR) != 96 || env != "rev17" || vcpus < 1 || mem < 1 {
				rt.Fatalf("an RTMR0 for env %q, %d vCPUs, %d GiB", env, vcpus, mem)
			}
			if uint64(r.HOB+8) > shapeEnvs[env].hobSize {
				rt.Fatalf("a TD HOB of %d bytes", r.HOB)
			}
			if mem > 1<<24 || r.RAM != uint64(mem)<<30 {
				rt.Fatalf("%d GiB of memory is described to the TD as %d bytes of RAM and firmware sections", mem, r.RAM)
			}
		}
		if env == "rev17" && r.Known != (r.Err == "") {
			rt.Fatalf("ShapeKnown(%d, %d) = %v, ShapeRTMR0: %q", vcpus, mem, r.Known, r.Err)
		}
	})
}

func TestPBTShapeNeverReturnsRepro(t *testing.T) {
	for _, mem := range []int{1 << 34, 1<<34 - 1} {
		if r, died := pbtShape("rev17", 2, mem); r == nil {
			t.Errorf("ShapeRTMR0(\"rev17\", 2, %d) %s", mem, died)
		}
	}
}

func TestPBTShapeRTMR0TellsShapesApart(t *testing.T) {
	max := ShapeMaxVCPUs("rev17")
	if max < 4 {
		t.Fatalf("max vCPUs %d", max)
	}
	rapid.Check(t, func(rt *rapid.T) {
		memGen := rapid.OneOf(rapid.IntRange(1, 1024), rapid.SampledFrom([]int{1, 2, 3, 4, 1<<34 + 1, 1<<34 + 2, 1<<34 + 3, 1<<34 + 4, 1<<35 + 4}))
		v1, m1 := rapid.IntRange(1, max).Draw(rt, "v1"), memGen.Draw(rt, "m1")
		v2, m2 := rapid.IntRange(1, max).Draw(rt, "v2"), memGen.Draw(rt, "m2")
		if rapid.Bool().Draw(rt, "sameVCPUs") {
			v2 = v1
		}
		a, err1 := ShapeRTMR0("rev17", v1, m1)
		b, err2 := ShapeRTMR0("rev17", v2, m2)
		if err1 != nil || err2 != nil {
			return
		}
		if bytes.Equal(a, b) != (v1 == v2 && m1 == m2) {
			rt.Fatalf("%d vCPUs / %d GiB and %d vCPUs / %d GiB have RTMR0 equal: %v", v1, m1, v2, m2, bytes.Equal(a, b))
		}
		again, _ := ShapeRTMR0("rev17", v1, m1)
		if !bytes.Equal(a, again) {
			rt.Fatal("not deterministic")
		}
	})
}

func TestPBTShapeMemoryWrapRepro(t *testing.T) {
	a, err := ShapeRTMR0("rev17", 2, 4)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ShapeRTMR0("rev17", 2, 1<<34+4)
	if err == nil && bytes.Equal(a, b) {
		t.Errorf("ShapeRTMR0 of 2 vCPUs and %d GiB is the RTMR0 of 2 vCPUs and 4 GiB", 1<<34+4)
	}
	if ShapeKnown(2, 1<<34+4) {
		t.Errorf("ShapeKnown(2, %d) is true", 1<<34+4)
	}
}

func TestPBTShapeHugeVCPUsRefusedCheaplyRepro(t *testing.T) {
	const vcpus = 200_000
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, err := ShapeRTMR0("rev17", vcpus, 4)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatalf("%d vCPUs accepted", vcpus)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 16 {
		t.Errorf("refusing %d vCPUs (the firmware's HOB section holds %d) allocated %d MiB and took %v: the tables are built in full before their size is checked", vcpus, ShapeMaxVCPUs("rev17"), mb, took)
	}
}
