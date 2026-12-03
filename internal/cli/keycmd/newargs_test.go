package keycmd

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// entryFlags are exactly the flags of the entry point's own flag set, each
// boolean or not as there: a flag that takes a value there and none here
// (or the other way round) would let trajrl read another --size than the
// platform takes.
func TestEntryFlagsAreTheServers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "control", "sshd.go"))
	if err != nil {
		t.Skip("no internal/control/sshd.go here")
	}
	src := string(b)
	start := strings.Index(src, "fs := flag.NewFlagSet(args[0], flag.ContinueOnError)")
	end := strings.Index(src, "// Flags may come before or after the name.")
	if start < 0 || end < start {
		t.Fatal("the entry point's flag set is not where this test looks for it")
	}
	got := map[string]bool{}
	for _, m := range regexp.MustCompile(`fs\.(Bool|String|Int|Duration|Uint64|Float64|Var)\((?:[^,"]+, )?"([a-z-]+)"`).FindAllStringSubmatch(src[start:end], -1) {
		got[m[2]] = m[1] == "Bool"
	}
	if !maps.Equal(got, entryFlags) {
		t.Fatalf("the entry point's flags are %v; entryFlags has %v", got, entryFlags)
	}
}

func TestParseNew(t *testing.T) {
	for _, c := range []struct {
		args       []string
		name, size string
		sizes      int
		err        bool
	}{
		{args: []string{"new"}},
		{args: []string{"new", "web"}, name: "web"},
		{args: []string{"new", "web", "--size", "h100x8"}, name: "web", size: "h100x8", sizes: 1},
		{args: []string{"new", "web", "-size=h100x8"}, name: "web", size: "h100x8", sizes: 1},
		{args: []string{"new", "--size", "h100x8"}, size: "h100x8", sizes: 1},
		// The value of -label is "-size", as the entry point reads it.
		{args: []string{"new", "web", "-label", "-size", "-size", "h100x8"}, name: "web", size: "h100x8", sizes: 1},
		{args: []string{"new", "web", "--size", "small", "--size", "h100x2"}, name: "web", size: "h100x2", sizes: 2},
		{args: []string{"new", "-policy", "p.json", "-dir", "d", "web", "--disk", "50", "--json", "--size", "small"}, name: "web", size: "small", sizes: 1},
		{args: []string{"new", "-setup-script", "-size", "web", "--size", "small"}, name: "web", size: "small", sizes: 1},
		{args: []string{"new", "--", "web", "--size", "small"}, name: "web", size: "small", sizes: 1},
		// What the entry point would refuse, or a name after its flags.
		{args: []string{"new", "web", "--size"}, err: true},
		{args: []string{"new", "web", "--bogus", "x"}, err: true},
		{args: []string{"new", "web", "-label", "-size", "h100x8"}, err: true},
		{args: []string{"new", "--size", "small", "web"}, err: true},
		{args: []string{"new", "-image"}, err: true},
	} {
		n, err := ParseNew(c.args)
		if c.err {
			if err == nil {
				t.Errorf("%q: no error; size %q", c.args, n.EntryValue("size"))
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		if n.Name != c.name || n.EntryValue("size") != c.size || len(n.Entry("size")) != c.sizes {
			t.Errorf("%q: name %q size %q (%d); want %q %q (%d)", c.args, n.Name, n.EntryValue("size"), len(n.Entry("size")), c.name, c.size, c.sizes)
		}
	}
	if _, err := ParseNew([]string{"new", "web", "-h"}); !IsHelp(err) {
		t.Errorf("-h: %v", err)
	}
	if _, err := ParseNew([]string{"new", "web", "-label", "-h"}); err != nil {
		t.Errorf("-label -h: %v", err)
	}
	n, err := ParseNew([]string{"new", "-y", "web", "-label", "-y", "--gpu"}, "y", "gpu")
	if err != nil || n.EntryValue("label") != "-y" || len(n.Entry("y")) != 0 || len(n.Own("y")) != 1 || len(n.Entry("gpu")) != 1 {
		t.Errorf("-y and --gpu as flags: %v %v %v", err, n.entry, n.own)
	}
}
