package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

const gpuSizesJSON = `[{"name":"small","vcpus":1,"memory_gib":2,"default":true,"per_hour":0.36},{"name":"h100x2","vcpus":30,"memory_gib":120,"gpus":2,"gpu_model":"h100","image":"gpu","free":1,"per_hour":72}]`

// gpuEntry is an entry point offering small and h100x2 (one machine free),
// with a balance that pays for it.
func gpuEntry(t *testing.T) *fakeEntry {
	return gpuEntryWith(t, gpuSizesJSON, "", `{"currency":"USD","balance":500}`)
}

func gpuEntryWith(t *testing.T, sizes, prices, bill string) *fakeEntry {
	return newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
		f := strings.Fields(cmd)
		switch {
		case cmd == "sizes --json":
			fmt.Fprintln(out, sizes)
		case cmd == "billing prices --json" && prices != "":
			fmt.Fprintln(out, prices)
		case cmd == "billing --json" && bill != "":
			fmt.Fprintln(out, bill)
		case f[0] == "new":
			fmt.Fprintln(out, f[1]+": created")
		default:
			fmt.Fprintln(errw, "no TD waiting")
			return 1
		}
		return 0
	})
}

// gpuPolicyFile adds a launch policy for 2 h100 GPUs to the policy directory.
func gpuPolicyFile(t *testing.T) string {
	return gpuPolicyFor(t, "h100", 2)
}

func gpuPolicyFor(t *testing.T, model string, gpus int) string {
	t.Helper()
	path := testPolicy(t, filepath.Join(policyDir(), fmt.Sprintf("%sx%d.json", model, gpus)), "2")
	var p map[string]any
	b, _ := os.ReadFile(path)
	json.Unmarshal(b, &p)
	p["gpus"], p["gpu_model"], p["nvswitches"] = gpus, model, 1
	b, _ = json.Marshal(p)
	os.WriteFile(path, b, 0o600)
	return path
}

func newSent(e *fakeEntry) []string {
	execs, _ := e.seen()
	var n []string
	for _, x := range execs {
		if strings.HasPrefix(x, "new ") {
			n = append(n, withoutRequestID(x))
		}
	}
	return n
}

// A GPU size is rented only after a yes: without a terminal, -y; --gpu
// needs a terminal to pick on; a CPU size is created as before.
func TestNewGPUConfirm(t *testing.T) {
	e := gpuEntry(t)
	h := newHome(t, e)
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, h, "a passphrase of length"))
	type errJSON struct {
		Error string `json:"error"`
		Code  int    `json:"code"`
		Next  string `json:"next"`
	}

	_, errs, code := trajrl(t, "", "new", "--gpu", "--json")
	var j errJSON
	if code != 3 || json.Unmarshal([]byte(lastLine(errs)), &j) != nil || j.Code != 3 || j.Next != "trajrl offers" {
		t.Fatalf("new --gpu without a terminal: %d %q", code, errs)
	}
	if _, errs, code := trajrl(t, "", "new", "--gpu", "--size", "h100x2"); code != 2 || !strings.Contains(errs, "not both") {
		t.Fatalf("new --gpu --size: %d %q", code, errs)
	}

	_, errs, code = trajrl(t, "", "new", "train", "--size", "h100x2", "--json")
	j = errJSON{}
	if code != 3 || json.Unmarshal([]byte(lastLine(errs)), &j) != nil || j.Next != "trajrl new train --size h100x2 --json -y" {
		t.Fatalf("new train --size h100x2 without -y: %d %q", code, errs)
	}
	if _, errs, code := trajrl(t, "", "new", "--size", "h100x2"); code != 3 || !strings.Contains(errs, "rented only with -y: trajrl new --size h100x2 -y") {
		t.Fatalf("new --size h100x2 without -y: %d %q", code, errs)
	}
	if n := newSent(e); len(n) != 0 {
		t.Fatalf("the entry point was asked %q", n)
	}

	trajrl(t, "", "new", "-y", "--size", "h100x2")
	if n := newSent(e); len(n) != 1 || !regexp.MustCompile(`^new box-[0-9a-f]{6} --size h100x2 --gpu-confirmed$`).MatchString(n[0]) {
		t.Fatalf("new -y --size h100x2: the entry point was asked %q", n)
	}

	// CPU sizes: no question, as before; NAME made up before the
	// platform's flags.
	trajrl(t, "", "new", "--size", "small")
	trajrl(t, "", "new", "-y", "--size", "small")
	trajrl(t, "", "new", "web")
	n := newSent(e)
	if len(n) != 4 || !regexp.MustCompile(`^new box-[0-9a-f]{6} --size small$`).MatchString(n[1]) ||
		!regexp.MustCompile(`^new box-[0-9a-f]{6} --size small$`).MatchString(n[2]) || n[3] != "new web" {
		t.Fatalf("CPU new: the entry point was asked %q", n)
	}
	execs, _ := e.seen()
	if i := slices.Index(execs, "billing --json"); i >= 0 && i > slices.IndexFunc(execs, func(x string) bool { return withoutRequestID(x) == n[0] }) {
		t.Fatalf("billing was asked for a CPU size: %q", execs)
	}
	sizes := 0
	for _, x := range execs {
		if x == "sizes --json" {
			sizes++
		}
	}
	if sizes != 3 {
		t.Fatalf("sizes was asked %d times, not 3 (only for h100x2): %q", sizes, execs)
	}
}

func gpuHome(t *testing.T, e *fakeEntry) {
	t.Helper()
	h := newHome(t, e)
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, h, "a passphrase of length"))
	gpuPolicyFile(t)
}

// Finding 1: a repeated --size, in any form, is refused before anything
// is asked: the platform would take the last one.
func TestNewRepeatedSize(t *testing.T) {
	e := gpuEntry(t)
	gpuHome(t, e)
	for _, args := range [][]string{
		{"new", "web", "--size", "small", "--size", "h100x2"},
		{"new", "--size=small", "--size", "h100x2"},
		{"new", "-size", "small", "-size=h100x2", "-y"},
		{"new", "--size", "h100x2", "--size", "h100x8", "-y"},
		{"new", "--gpu", "--size", "h100x2", "--size", "small"},
	} {
		_, errs, code := trajrl(t, "", args...)
		if code != 2 || !strings.Contains(errs, "--size") {
			t.Errorf("%q: %d %q", args, code, errs)
		}
	}
	if n := newSent(e); len(n) != 0 {
		t.Fatalf("the entry point was asked %q", n)
	}
}

// Finding 2: a GPU size the platform does not list is confirmed all the
// same, after its policy check.
func TestNewUnlistedGPUSize(t *testing.T) {
	e := gpuEntry(t)
	gpuHome(t, e)
	if _, errs, code := trajrl(t, "", "new", "--size", "h100x8"); code != 3 || !strings.Contains(errs, "rented only with -y: trajrl new --size h100x8 -y") {
		t.Fatalf("new --size h100x8 without -y: %d %q", code, errs)
	}
	if n := newSent(e); len(n) != 0 {
		t.Fatalf("the entry point was asked %q", n)
	}
	if _, errs, _ := trajrl(t, "", "new", "-y", "--size", "h100x8"); !strings.Contains(errs, "Renting h100x8 (8 × NVIDIA H100) · price not known") {
		t.Fatalf("new -y --size h100x8: %q", errs)
	}
	if n := newSent(e); len(n) != 1 || !strings.HasSuffix(n[0], " --size h100x8 --gpu-confirmed") {
		t.Fatalf("the entry point was asked %q", n)
	}
}

// Findings 3, 4 and 6: with -y too, a GPU size is refused when no machine
// is free or the balance does not pay one hour of it and of what runs; the
// price falls back to the sizes' when billing prices lacks it.
func TestNewGPUYesChecks(t *testing.T) {
	prices := `{"currency":"USD","size_per_hour":{"small":0.36,"h100x2":72}}`
	for _, c := range []struct {
		name, sizes, prices, bill string
		code                      int
		says, next                string
	}{
		{"none free", strings.Replace(gpuSizesJSON, `"free":1`, `"free":0`, 1), prices, `{"currency":"USD","balance":500}`, 1, "no h100x2 machine is free now", "trajrl sizes"},
		{"under an hour", gpuSizesJSON, prices, `{"currency":"USD","balance":50}`, 1, "your balance, $50.00, is less than one hour", "trajrl billing"},
		{"burn", gpuSizesJSON, prices, `{"currency":"USD","balance":100,"burn_per_hour":30}`, 1, "is less than one hour of h100x2 ($72.00) with what runs now ($30.00 / hour)", "trajrl billing"},
		{"negative", gpuSizesJSON, prices, `{"currency":"USD","balance":-5}`, 1, "your balance, -$5.00,", "trajrl billing"},
		{"sizes price", gpuSizesJSON, `{"currency":"USD","size_per_hour":{"small":0.36}}`, `{"currency":"USD","balance":50}`, 1, "($72.00)", "trajrl billing"},
		{"one hour", gpuSizesJSON, prices, `{"currency":"USD","balance":200,"burn_per_hour":30}`, 0, "$72.00 / hour · balance $200.00, about 1 hour", ""},
		{"hours", gpuSizesJSON, prices, `{"currency":"USD","balance":502}`, 0, "about 6 hours", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := gpuEntryWith(t, c.sizes, c.prices, c.bill)
			gpuHome(t, e)
			_, errs, code := trajrl(t, "", "new", "-y", "--size", "h100x2")
			if c.code != 0 && code != c.code || !strings.Contains(errs, c.says) || c.next != "" && !strings.Contains(errs, "next: "+c.next) {
				t.Fatalf("%d %q", code, errs)
			}
			if n := newSent(e); len(n) != 1-c.code {
				t.Fatalf("the entry point was asked %q", n)
			}
		})
	}
}

// Finding 5: NAME after the platform's flags is refused before anything.
func TestNewNameAfterFlags(t *testing.T) {
	e := gpuEntry(t)
	gpuHome(t, e)
	for _, args := range [][]string{
		{"new", "--size", "small", "web"},
		{"new", "--size", "h100x2", "train", "-y"},
	} {
		_, errs, code := trajrl(t, "", args...)
		if code != 2 || !strings.Contains(errs, "NAME goes before") {
			t.Errorf("%q: %d %q", args, code, errs)
		}
	}
	if n := newSent(e); len(n) != 0 {
		t.Fatalf("the entry point was asked %q", n)
	}
}

// Finding 7: the next command is the owner's own, with -y.
func TestNewGPUNextKeepsFlags(t *testing.T) {
	e := gpuEntry(t)
	gpuHome(t, e)
	pol := gpuPolicyFile(t)
	_, errs, code := trajrl(t, "", "new", "-policy", pol, "--prompt", "fix the bug's test", "train", "--size", "h100x2", "--disk", "50", "--json")
	var j struct {
		Next string `json:"next"`
	}
	want := "trajrl new -policy " + pol + " --prompt 'fix the bug'\\''s test' train --size h100x2 --disk 50 --json -y"
	if code != 3 || json.Unmarshal([]byte(lastLine(errs)), &j) != nil || j.Next != want {
		t.Fatalf("%d %q, want next %q", code, errs, want)
	}
}

func TestMoneyAndHours(t *testing.T) {
	for _, c := range []struct {
		cur  string
		v    float64
		want string
	}{{"USD", -5, "-$5.00"}, {"EUR", -5, "-5.00 EUR"}, {"", 0.001, "$0.001"}, {"", -0.001, "-$0.001"}, {"EUR", 72, "72.00 EUR"}} {
		if got := money(c.cur, c.v); got != c.want {
			t.Errorf("money(%q, %v) = %q, want %q", c.cur, c.v, got, c.want)
		}
	}
	for _, c := range []struct {
		balance, perHour, burn float64
		hours                  int
		ok                     bool
	}{{502, 72, 0, 6, true}, {100, 72, 30, 0, false}, {102, 72, 30, 1, true}, {71.99, 72, 0, 0, false}, {-5, 72, 0, 0, false}} {
		if h, ok := afford(c.balance, c.perHour, c.burn); h != c.hours || ok != c.ok {
			t.Errorf("afford(%v, %v, %v) = %d, %v", c.balance, c.perHour, c.burn, h, ok)
		}
	}
	if aboutHours(1) != "about 1 hour" || aboutHours(6) != "about 6 hours" {
		t.Errorf("aboutHours: %q %q", aboutHours(1), aboutHours(6))
	}
	ph := 72.0
	rows := offerRows([]offer{{ID: "g1:h100x2", Machine: "g1", VCPUs: 30, MemoryGiB: 120, GPUs: 2, GPUModel: "h100", PerHour: &ph, Currency: "EUR", CPUModel: "INTEL(R) XEON(R) PLATINUM 8575C", DiskGiB: 200, MaxDiskGiB: 200},
		{ID: "c1:1c2g", Machine: "c1", VCPUs: 1, MemoryGiB: 2, DiskGiB: 10, MaxDiskGiB: 100}, {Name: "small", VCPUs: 1, MemoryGiB: 2}})
	if got := strings.Join(rows[0].Cells, "|"); got != "g1|30|120 GiB|200 GiB|2 × NVIDIA H100|72.00 EUR|yes|-|INTEL XEON PLATINUM 8575C" || rows[0].Picked != "g1 · 2 × NVIDIA H100 · 200 GiB disk · 72.00 EUR / hour" || !rows[0].Free {
		t.Errorf("offerRows: %+v", rows[0])
	}
	if rows[1].Cells[3] != "10-100 GiB" || rows[2].Cells[3] != "-" {
		t.Errorf("offerRows: the disk of a menu host's row %q, of a size's %q", rows[1].Cells[3], rows[2].Cells[3])
	}
	no := false
	plain := offerRows([]offer{{ID: "g1:h100x2", Machine: "g1", GPUs: 2, GPUModel: "h100", Confidential: &no}})[0]
	if plain.Cells[4] != "2 × NVIDIA H100, not confidential" || plain.Picked != "g1 · 2 × NVIDIA H100, not confidential" {
		t.Errorf("offerRows: a non-confidential machine's row: %+v", plain)
	}
}

// A command line quoted as one word is refused, not forwarded: it would
// rent a GPU machine past the confirmation.
func TestQuotedCommandRefused(t *testing.T) {
	e := gpuEntry(t)
	gpuHome(t, e)
	for _, args := range [][]string{
		{"new web --size h100x2"},
		{"new web --size h100x2", "-y"},
		{"ls --json"},
	} {
		_, errs, code := trajrl(t, "", args...)
		if code != 2 || !strings.Contains(errs, "without the quotes") {
			t.Errorf("%q: %d %q", args, code, errs)
		}
	}
	if execs, _ := e.seen(); len(execs) != 0 {
		t.Fatalf("the entry point was asked %q", execs)
	}
}

// The size trajrl checks is the size the platform takes: new's flags are
// read as Go's flag package reads them, trajrl's and then the entry
// point's, and a line they cannot read is refused before anything.
func TestNewSizeAsThePlatformReadsIt(t *testing.T) {
	e := gpuEntry(t)
	gpuHome(t, e)
	gpuPolicyFor(t, "h100", 8)
	for _, args := range [][]string{
		// -label takes "-size" as its value: the size is h100x8.
		{"new", "web", "-label", "-size", "-size", "h100x8"},
		{"new", "web", "-size=h100x8"},
		{"new", "web", "--size", "h100x8"},
		{"new", "-setup-script", "-size", "web", "--size", "h100x8"},
	} {
		_, errs, code := trajrl(t, "", args...)
		if code != 3 || !strings.Contains(errs, "h100x8 is a whole GPU machine") {
			t.Errorf("%q: %d %q", args, code, errs)
		}
	}
	for _, args := range [][]string{
		// What the platform would not read as said, or -y as a value.
		{"new", "web", "-label", "-size", "h100x8"},
		{"new", "web", "--bogus", "--size", "h100x8"},
		{"new", "web", "--size"},
		{"new", "web", "-label", "-y", "--size", "h100x8"},
		{"new", "web", "-label", "--gpu"},
	} {
		_, errs, code := trajrl(t, "", args...)
		if code != 2 {
			t.Errorf("%q: %d %q", args, code, errs)
		}
	}
	if n := newSent(e); len(n) != 0 {
		t.Fatalf("the entry point was asked %q", n)
	}
	// A CPU size with a label: created as before.
	trajrl(t, "", "new", "web", "-label", "-x", "--size", "small")
	if n := newSent(e); len(n) != 1 || n[0] != "new web -label -x --size small" {
		t.Fatalf("CPU new: the entry point was asked %q", n)
	}
}

// The balance is checked for a priced GPU size; when it cannot be read it
// is rented only where the platform has no billing.
func TestNewGPUBalanceUnknown(t *testing.T) {
	for _, c := range []struct {
		name, said string
		rented     bool
	}{
		{"unreadable", "no answer from the ledger", false},
		{"not json", "", false},
		{"billing off", "billing: billing is not in use here", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
				switch f := strings.Fields(cmd); {
				case cmd == "sizes --json":
					fmt.Fprintln(out, gpuSizesJSON)
				case cmd == "billing --json" && c.said == "":
					fmt.Fprintln(out, "balance 500")
				case cmd == "billing --json":
					fmt.Fprintln(errw, c.said)
					return 1
				case f[0] == "new":
					fmt.Fprintln(out, f[1]+": created")
				default:
					fmt.Fprintln(errw, "no TD waiting")
					return 1
				}
				return 0
			})
			gpuHome(t, e)
			_, errs, code := trajrl(t, "", "new", "-y", "--size", "h100x2")
			n := newSent(e)
			if c.rented {
				if len(n) != 1 {
					t.Fatalf("%d %q; the entry point was asked %q", code, errs, n)
				}
				return
			}
			if code != 1 || !strings.Contains(errs, "your balance could not be read") || !strings.Contains(errs, "next: trajrl billing") || len(n) != 0 {
				t.Fatalf("%d %q; the entry point was asked %q", code, errs, n)
			}
		})
	}
}

// The platform's "confidential": false makes a sandbox plain only for a GPU
// size this machine never unlocked: a TD on record here or a CPU size keeps
// its verified host key, and verify --all checks it.
func TestPlainNeedsNoTDRecord(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nfor a; do echo \"arg $a\"; done\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh for the stand-in ssh")
	}
	views := map[string]string{
		"gpu": `{"name":"gpu","id":"sbx-00000000000000c3","state":"running","size":"h100x2","confidential":false}`,
		"td":  `{"name":"td","id":"` + idB + `","state":"running","size":"h100x2","confidential":false}`,
		"cpu": `{"name":"cpu","id":"sbx-00000000000000d4","state":"running","size":"small","confidential":false}`,
	}
	newHome(t, newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
		f := strings.Fields(cmd)
		switch {
		case cmd == "ls --json":
			fmt.Fprintf(out, "[%s,%s,%s]\n", views["gpu"], views["td"], views["cpu"])
		case len(f) == 3 && f[0] == "show" && f[2] == "--json" && views[f[1]] != "":
			fmt.Fprintln(out, views[f[1]])
		default:
			fmt.Fprintf(errw, "unexpected: %s\n", cmd)
			return 2
		}
		return 0
	}))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	putRecord(t, ownerkey.Record{ID: idB, Name: "td"})

	out, errs, code := trajrl(t, "", "ssh", "gpu", "--", "nvidia-smi")
	if code != 3 || !strings.Contains(out, "arg StrictHostKeyChecking=accept-new\n") || !strings.Contains(errs, "gpu is a non-confidential GPU sandbox") {
		t.Fatalf("ssh to a plain GPU sandbox: %d %q %q", code, out, errs)
	}
	for name, why := range map[string]string{"td": "this machine unlocked td (" + idB + ") as a confidential sandbox", "cpu": `its size "small" is no GPU size`} {
		out, errs, code := trajrl(t, "", "ssh", name, "--", "true")
		if code != 255 || out != "" || !strings.Contains(errs, "the platform says "+name+" is not confidential, but "+why) {
			t.Fatalf("ssh to %s said non-confidential: %d %q %q", name, code, out, errs)
		}
	}
	_, errs, code = trajrl(t, "", "verify", "--all")
	if code != 1 || !strings.Contains(errs, "with nothing to verify: gpu\n") || !strings.Contains(errs, "2 of 2 running sandboxes NOT VERIFIED: td cpu") {
		t.Fatalf("verify --all: %d %q", code, errs)
	}
}
