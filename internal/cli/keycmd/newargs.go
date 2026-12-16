package keycmd

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/proto"
)

// entryFlags are the flags of the entry point's own parse of a command
// (internal/control/sshd.go, the flag set made before "Flags may come
// before or after the name"), true for a boolean one.
// TestEntryFlagsAreTheServers holds them to that file.
var entryFlags = map[string]bool{
	"json": true, "disk": false, "yes": true, "timeout": false, "size": false, "image": false,
	"setup-script": false, "label": false, "exp": false, "cmds": false, "range": false,
	"wait": true, "no-wait": true, "name": false, "l": true, "log": true, "lines": false,
	"direct": true, "tag": false, "rm": true, "gpu-confirmed": true, "to-restart": true,
	"offer": false, "vcpus": false, "memory": false, "max-price": false, "request-id": false,
	"avoid": false,
}

// seenFlag keeps every value a flag is given, in order.
type seenFlag struct {
	vals   map[string][]string
	name   string
	isBool bool
}

func (s seenFlag) String() string     { return "" }
func (s seenFlag) IsBoolFlag() bool   { return s.isBool }
func (s seenFlag) Set(v string) error { s.vals[s.name] = append(s.vals[s.name], v); return nil }

func seenSet(name string, flags map[string]bool, vals map[string][]string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	for f, isBool := range flags {
		fs.Var(seenFlag{vals, f, isBool}, f, "")
	}
	return fs
}

// NewArgs is new's command line read as Go's flag package reads it: first
// by trajrl's own flag set up to NAME, then what trajrl sends the entry
// point after NAME, by the entry point's own flag set.
type NewArgs struct {
	Name  string
	own   map[string][]string
	entry map[string][]string
	// Image is a sandbox image given with trajrl's -image or the
	// platform's --image REF (image.go).
	Image bool
}

// Own is every value given to trajrl's flag name, in order.
func (n *NewArgs) Own(name string) []string { return n.own[name] }

// Entry is every value given to the platform's flag name, in order: the
// entry point takes the last.
func (n *NewArgs) Entry(name string) []string { return n.entry[name] }

// EntryValue is the value the entry point takes for its flag name, "" if
// it is not given.
func (n *NewArgs) EntryValue(name string) string {
	if v := n.entry[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// OwnValue is the value trajrl takes for its flag name, "" if not given.
func (n *NewArgs) OwnValue(name string) string {
	if v := n.own[name]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// ParseNew reads new's args (args[0] is "new") as trajrl and then the
// entry point would, so that what trajrl checks (a GPU size, above all) is
// what the platform acts on. extra are more boolean flags taken in either
// part (trajrl's -y and --gpu, before they are taken out). It returns
// flag.ErrHelp for -h or -help as a flag, and an error for anything the
// two flag sets would refuse, or that is not a flag after NAME.
func ParseNew(args []string, extra ...string) (*NewArgs, error) {
	n := &NewArgs{own: map[string][]string{}, entry: map[string][]string{}}
	ownFlags := map[string]bool{}
	newFlags().VisitAll(func(f *flag.Flag) {
		b, ok := f.Value.(interface{ IsBoolFlag() bool })
		ownFlags[f.Name] = ok && b.IsBoolFlag()
	})
	eFlags := map[string]bool{}
	for f, b := range entryFlags {
		eFlags[f] = b
	}
	for _, f := range extra {
		ownFlags[f], eFlags[f] = true, true
	}
	own := seenSet("new", ownFlags, n.own)

	// trajrl's flags run up to NAME, or to the first flag that is not
	// trajrl's (no NAME: the platform's begin there), as NameOfNew.
	i := 1
	for i < len(args) {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' {
			break
		}
		name, _, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		f := own.Lookup(name)
		if f == nil {
			break
		}
		if hasVal || ownFlags[name] {
			i++
		} else {
			i += 2
		}
	}
	end := min(i, len(args))
	if err := own.Parse(args[1:end]); err != nil {
		return nil, err
	}
	if own.NArg() > 0 {
		return nil, fmt.Errorf("%q among trajrl's flags", own.Arg(0))
	}
	rest := args[end:]
	switch {
	case len(rest) > 0 && rest[0] == "--":
		if len(rest) > 1 {
			n.Name, rest = rest[1], rest[2:]
		} else {
			rest = nil
		}
	case len(rest) > 0 && (len(rest[0]) < 2 || rest[0][0] != '-'):
		n.Name, rest = rest[0], rest[1:]
	}

	// What unlock sends the entry point after NAME: --json taken off, and
	// --image REF taken as the sandbox's image.
	rest = slices.DeleteFunc(slices.Clone(rest), clierr.IsJSONFlag)
	ref, rest, err := imageFromEntryArgs(rest)
	if err != nil {
		return nil, err
	}
	n.Image = ref != "" || len(n.own["image"]) > 0
	pos, err := parseEntry(rest, eFlags, n.entry)
	if err != nil {
		return nil, err
	}
	if len(pos) > 0 {
		return nil, fmt.Errorf("%q among the platform's flags is not a flag (NAME goes before them)", pos[0])
	}
	if len(n.entry["image"]) > 0 {
		n.Image = true
	}
	return n, nil
}

// parseEntry parses args as the entry point does: flags before or after
// names, the flag set run again after each name. It returns the names.
func parseEntry(args []string, flags map[string]bool, vals map[string][]string) ([]string, error) {
	fs := seenSet("new", flags, vals)
	var names []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) > 0 {
			names = append(names, args[0])
			args = args[1:]
		}
	}
	return names, nil
}

type Asked struct {
	Offer            string
	VCPUs, MemoryGiB int
	AtLeast          bool
	Size             string
}

func (n *NewArgs) Asked() (Asked, error) { return askedOf(n.entry) }

func askedOf(entry map[string][]string) (Asked, error) {
	var a Asked
	kinds := 0
	if v := entry["offer"]; len(v) > 0 {
		kinds++
		if len(v) > 1 {
			return a, errors.New("--offer is given more than once: give it once")
		}
		a.Offer = v[0]
		at := strings.LastIndex(a.Offer, ":")
		vcpus, memoryGiB, shaped := proto.ParseShape(a.Offer[at+1:])
		switch {
		case at > 0 && shaped:
			a.VCPUs, a.MemoryGiB = vcpus, memoryGiB
		case at > 0 && proto.SizeGPUs(a.Offer[at+1:]) > 0:
			a.Size = a.Offer[at+1:]
		default:
			return a, fmt.Errorf("%q is not an offer's ID: one is MACHINE:SHAPE, as the platform's offers lists them (m-3cbae413828b7140:4c16g)", a.Offer)
		}
	}
	for flag, to := range map[string]*int{"vcpus": &a.VCPUs, "memory": &a.MemoryGiB} {
		v := entry[flag]
		if len(v) == 0 {
			continue
		}
		n, err := strconv.Atoi(v[len(v)-1])
		if err != nil || n < 1 {
			return a, fmt.Errorf("--%s %s: a whole number, 1 or more", flag, v[len(v)-1])
		}
		*to, a.AtLeast = n, true
	}
	if a.AtLeast || len(entry["max-price"]) > 0 {
		kinds++
	}
	if v := entry["size"]; len(v) > 0 {
		kinds++
		a.Size = v[len(v)-1]
	}
	if kinds > 1 {
		return a, errors.New("give one of --offer ID, --vcpus N --memory GIB [--max-price USD], --size NAME")
	}
	return a, nil
}

func askedFromEntryArgs(args []string) (Asked, error) {
	vals := map[string][]string{}
	if _, err := parseEntry(args, entryFlags, vals); err != nil {
		return Asked{}, fmt.Errorf("new's flags cannot be read as the platform reads them: %w", err)
	}
	return askedOf(vals)
}

// IsHelp tells whether err is ParseNew's for -h or -help.
func IsHelp(err error) bool { return errors.Is(err, flag.ErrHelp) }

// FlagWithValue is the name of a flag that is given v as its value, ""
// if none is.
func (n *NewArgs) FlagWithValue(v string) string {
	for _, m := range []map[string][]string{n.own, n.entry} {
		for f, vals := range m {
			if slices.Contains(vals, v) {
				return f
			}
		}
	}
	return ""
}
