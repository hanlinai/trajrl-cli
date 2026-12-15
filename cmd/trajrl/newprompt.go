package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/attest"
	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/proto"
)

// published is the platform's launch policies this trajrl carries:
// policies/rev<N>/<model>/<size>.json, as tests/policy-publish.py lays them
// out, released with the binary that is built from the same tree.
//
//go:embed all:policies
var published embed.FS

// newFirst asks, before "new", what a first sandbox on this machine needs:
// which image, a disk key (the launch policies newPolicies saw to first).
// Enter takes the default.
// Without a terminal, with --json or with -y/--yes, the defaults are taken
// without asking, and a disk key is not made (it needs a passphrase). It
// returns the arguments for new, -y/--yes taken out.
func newFirst(args []string) []string {
	given := args
	yes, gpu := false, false
	out := args[:1:1]
	for _, a := range args[1:] {
		switch a {
		case "-y", "--yes":
			yes = true
		case "-gpu", "--gpu":
			gpu = true
		default:
			out = append(out, a)
		}
	}
	args = out
	// What is checked here (a GPU size above all) is read as Go's flag
	// package reads it, trajrl's and then the entry point's: what the
	// platform acts on. A line they read otherwise than said is refused.
	line, err := keycmd.ParseNew(args)
	if keycmd.IsHelp(err) {
		return args
	}
	if late := keycmd.NameAfterFlags(args); late != "" {
		os.Exit(failNext(clierr.Usage, "", "%s comes after the platform's flags: NAME goes before them (%s new NAME --size SIZE ...)", late, prog))
	}
	if err != nil {
		os.Exit(failNext(clierr.Usage, "", "new's flags cannot be read as the platform would read them: %v", err))
	}
	if len(line.Entry("setup-script")) > 0 {
		name := line.Name
		if name == "" {
			name = "NAME"
		}
		fix := prog + " new -setup-script FILE " + name
		os.Exit(failNext(clierr.Usage, fix, "--setup-script among the platform's flags (after NAME) gets no script from %s and runs nothing: give it to %s, before NAME: %s", prog, prog, fix))
	}
	// -y, --yes and --gpu are taken out wherever they are: refused where
	// Go's flag package would read one as the value of the flag before it.
	g, err := keycmd.ParseNew(given, "y", "gpu")
	if err != nil {
		os.Exit(failNext(clierr.Usage, "", "new's flags cannot be read as the platform would read them: %v", err))
	}
	for _, w := range []string{"-y", "--yes", "-gpu", "--gpu"} {
		if f := g.FlagWithValue(w); f != "" {
			os.Exit(failNext(clierr.Usage, "", "%s is the value of -%s here, and %s would take it as its own flag: give -%s=VALUE", w, f, prog, f))
		}
	}
	if gpu && len(line.Entry("size")) > 0 {
		os.Exit(failNext(clierr.Usage, "", "--gpu picks the size: give --gpu or --size, not both"))
	}
	if len(line.Entry("size")) > 1 {
		os.Exit(failNext(clierr.Usage, "", "--size is given more than once: give it once"))
	}
	asked, err := line.Asked()
	if err != nil {
		os.Exit(failNext(clierr.Usage, "", "%v", err))
	}
	chosen := asked.Offer != "" || asked.AtLeast || len(line.Entry("max-price")) > 0 || len(line.Entry("size")) > 0
	if gpu && chosen {
		os.Exit(failNext(clierr.Usage, "", "--gpu picks the machine: give --gpu or --offer, --vcpus, --memory, --max-price, not both"))
	}
	if msg, next := newBlocked(args); msg != "" {
		os.Exit(failNext(clierr.Failed, next, "%s", msg))
	}
	pick := interactive() && !clierr.WantsJSON(args[1:])
	if gpu && !pick {
		os.Exit(failNext(clierr.NeedsOwner, prog+" offers", "--gpu picks a GPU machine on a terminal; without one, choose it from %s offers and give %s new [NAME] --offer ID -y. next: %s offers", prog, prog, prog))
	}
	ask := !yes && pick
	newPolicies(args, ask)
	c := loadConfigOrEmpty()
	var picked *offer
	if gpu || ask && !chosen {
		picked = pickOffer(c, gpu)
	}
	named, at := keycmd.NameOfNew(args)
	if named == "" {
		args = slices.Insert(args, at, newName())
	}
	// A GPU size boots only its own image (the platform's gpu image), so it is never asked for one.
	gpuSize := false
	switch size := line.EntryValue("size"); {
	case picked != nil:
		if picked.ID != "" {
			args = append(args, "--offer", picked.ID)
		} else {
			args = append(args, "--size", picked.Name)
		}
		if gpuSize = picked.GPUs > 0 || proto.SizeGPUs(picked.size()) > 0; gpuSize {
			args = confirmGPU(c, args, given, *picked, true, yes)
		} else {
			showOffer(c, args, *picked)
		}
	case asked.Offer != "" && asked.Size != "":
		gpuSize = true
		s, listed := offerByID(c, asked.Offer)
		args = confirmGPU(c, args, given, s, listed, yes)
	case asked.Offer != "" && ask:
		if s, listed := offerByID(c, asked.Offer); listed {
			showOffer(c, args, s)
		}
	case proto.SizeGPUs(size) > 0:
		gpuSize = true
		s, listed := gpuOffer(c, size)
		args = confirmGPU(c, args, given, s, listed, yes)
	}

	if ask && named != "" && !gpuSize && !line.Image {
		if choose("Image:", []string{"TrajRL system image", "Your own container image (REGISTRY/REPO@sha256:...)"}) == 1 {
			for {
				ref := askLine("Image, by digest (REGISTRY/REPO@sha256:...): ")
				if strings.Contains(ref, "/") && strings.Contains(ref, "@sha256:") {
					args = append([]string{args[0], "-image", ref}, args[1:]...)
					break
				}
				fmt.Fprintln(os.Stderr, "  name it by its digest, e.g. ghcr.io/you/app@sha256:4f2a...")
			}
		}
	}

	dir := line.OwnValue("dir")
	if dir == "" {
		dir = keycmd.DefaultDir()
	}
	if _, err := os.Stat(ownerkey.KeyFileIn(dir)); errors.Is(err, os.ErrNotExist) {
		if !ask || !yesNo("This machine has no disk key yet. Make one now?") {
			os.Exit(failNext(1, prog+" key init", "this machine has no disk key yet: run %s new NAME in a terminal, which makes one, or %s key init (or %s key restore, from your recovery phrase)", prog, prog, prog))
		}
		ki := []string{"key", "init"}
		if line.OwnValue("dir") != "" {
			ki = append(ki, "-dir", dir)
		}
		if pf := line.OwnValue("passphrase-file"); pf != "" {
			ki = append(ki, "-passphrase-file", pf)
		}
		keyCmd(ki)
		fmt.Fprintln(os.Stderr)
	}

	return args
}

// whatPolicyIs says in a few lines what a launch policy is, for one who
// has never heard of it.
const whatPolicyIs = `A launch policy lists the measurements a genuine TrajRL sandbox reports: its TD firmware,
its kernel and command line, and its TD attributes (not a debug TD). %s sends a sandbox the
key to its disk only when an Intel-signed quote from the TDX hardware matches one, so that
the platform cannot run anything else in its place; with no policy it has nothing to check
against, and refuses.
`

// newPolicies, before "new" asks or does anything, sees that there is a
// launch policy to verify the new sandbox against: one given with -policy,
// one in the policy directory, or TrajRL's published ones that this trajrl
// carries, which it then offers (taken without asking without a terminal,
// with --json or with -y/--yes). Without any, new could only fail after
// the questions, so it stops here and says why (#259). With policies in the
// directory, carried ones of an image revision and size it already holds a
// published policy of (another machine model) are added without asking; the other
// missing ones only after a yes in a terminal, otherwise a note says so and
// nothing is added.
func newPolicies(args []string, ask bool) {
	if helpAsked(args) || len(newLine(args).Own("policy")) > 0 {
		return
	}
	adoptPolicies("new", clierr.WantsJSON(args[1:]), ask)
}

func adoptPolicies(cmd string, asJSON, ask bool) {
	replaceRetracted()
	files := publishedPolicies()
	if have, _ := policies(); len(have) > 0 {
		var missing []string
		for _, f := range files {
			if !slices.Contains(have, filepath.Join(policyDir(), publishedName(f))) {
				missing = append(missing, f)
			}
		}
		// The same image revision and size on another machine model, when the
		// directory holds that revision's published policy of that size byte
		// for byte, is the same image on other hardware: taken without
		// asking, so that a sandbox the platform places on that hardware
		// unlocks. A size or a revision the owner does not hold is still
		// asked, so a "policy rm" stays removed.
		var sameSize, shaped []string
		missing = slices.DeleteFunc(missing, func(f string) bool {
			if heldSize(files, f) {
				sameSize = append(sameSize, f)
				return true
			}
			if heldSuperseded(f) {
				shaped = append(shaped, f)
				return true
			}
			return false
		})
		if len(shaped) > 0 {
			if err := addPublished(shaped); err != nil {
				fmt.Fprintf(os.Stderr, "note: the published launch policy for every shape of an image you already accept could not be added: %v\n", err)
			} else if !asJSON {
				fmt.Fprintf(os.Stderr, "note: added the published launch policy for every shape of an image revision you already accept by size\n")
			}
		}
		if len(sameSize) > 0 {
			if err := addPublished(sameSize); err != nil {
				fmt.Fprintf(os.Stderr, "note: the published launch policies for other hardware could not all be added: %v\n", err)
			} else if !asJSON {
				fmt.Fprintf(os.Stderr, "note: added %d published launch policies for other hardware of an image revision and size you already accept\n", len(sameSize))
			}
		}
		switch {
		case len(missing) == 0:
		case os.Getenv("TRAJRL_ACCEPT_PUBLISHED") == "1":
			if err := addPublished(missing); err != nil {
				fail(0, "%v", err)
			}
		case !ask:
			fmt.Fprintf(os.Stderr, "note: this %s carries %d published launch policies your policy directory does not have; they were not added (%s %s in a terminal asks, %s policy add FILE adds one, TRAJRL_ACCEPT_PUBLISHED=1 adds them all without asking)\n", prog, len(missing), prog, cmd, prog)
		case yesNo(fmt.Sprintf("This %s carries %d published launch policies your policy directory does not have (new sizes or image revisions). Accept them?", prog, len(missing))):
			if err := addPublished(missing); err != nil {
				fail(0, "%v", err)
			}
		}
		return
	}
	if len(files) == 0 {
		if !asJSON {
			fmt.Fprintf(os.Stderr, whatPolicyIs+"\n", prog)
		}
		what := "create"
		if cmd != "new" {
			what = cmd
		}
		os.Exit(failNext(clierr.Failed, prog+" policy add FILE", "cannot %s a sandbox yet: this %s carries none of TrajRL's published launch policies, "+
			"because TrajRL has not published them yet; a later %s will carry them (%s version shows this one). "+
			"If you have a policy you accept, add it with %s policy add FILE, or give -policy FILE", what, prog, prog, prog, prog))
	}
	if ask {
		fmt.Fprintf(os.Stderr, whatPolicyIs+"\n", prog)
		if !yesNo(fmt.Sprintf("No launch policy yet. Accept TrajRL's published policies (%d, carried by this %s)?", len(files), prog)) {
			os.Exit(failNext(clierr.Failed, prog+" policy add FILE", "no launch policy accepted: %s needs one to verify the sandbox against; %s", cmd, noPolicy()))
		}
	}
	if err := addPublished(files); err != nil {
		os.Exit(fail(1, "%v", err))
	}
}

func notSetUp(cfg check) string {
	return fmt.Sprintf("%s. next: %s auth login, or %s setup -entry HOST:PORT -entry-key KEY", cfg.Message, prog, prog)
}

func bootReady(cmd string, ask bool) func(given map[string]bool, dir string) []string {
	return func(given map[string]bool, dir string) []string {
		if !given["entry"] && !given["addr"] {
			cfg, c := checkConfig()
			if cfg.Status == "fail" {
				os.Exit(failNext(clierr.Failed, prog+" auth login", "%s", notSetUp(cfg)))
			}
			if key, _ := checkSSHKey(c); key.Status == "fail" && !given["i"] {
				if file, locked := c.identityFile(); file == "" {
					os.Exit(fail(clierr.Failed, "%v", noAccessKey(locked)))
				}
				os.Exit(failNext(clierr.Failed, fixCommand(key.Fix), "%s. next: %s", key.Message, key.Fix))
			}
		}
		if dir != "" {
			if _, err := os.Stat(ownerkey.KeyFileIn(dir)); errors.Is(err, os.ErrNotExist) {
				own := checkOwnerKey(dir)
				os.Exit(failNext(clierr.Failed, fixCommand(own.Fix), "%s. next: %s", own.Message, own.Fix))
			}
		}
		if given["policy"] {
			return nil
		}
		adoptPolicies(cmd, jsonMode, ask)
		pols, err := policies()
		if err != nil {
			os.Exit(fail(1, "%v", err))
		}
		return pols
	}
}

func newBlocked(args []string) (string, string) {
	cfg, c := checkConfig()
	if cfg.Status == "fail" {
		return notSetUp(cfg), prog + " auth login"
	}
	if key, _ := checkSSHKey(c); key.Status == "fail" {
		return fmt.Sprintf("%s. next: %s", key.Message, key.Fix), fixCommand(key.Fix)
	}
	if len(newLine(args).Own("policy")) > 0 {
		return "", ""
	}
	if pol := checkPolicies(); pol.Status == "fail" {
		return fmt.Sprintf("%s. next: %s", pol.Message, pol.Fix), fixCommand(pol.Fix)
	}
	return "", ""
}

// publishedPolicies are the paths of the policies this trajrl carries.
func publishedPolicies() []string {
	var files []string
	fs.WalkDir(published, "policies", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".json") {
			files = append(files, p)
		}
		return nil
	})
	return files
}

// retracted are carried policies once released with a fault: by published name, the SHA-256 of the faulty bytes.
// trajrl 0.6.3 and 0.6.4 carried rev17's hpe-proliant-dl320-gen12 policies named "small", "medium" and "large",
// the names of rev17's generic ones, and a directory holding both refused every quote ("with several launch policies
// each needs a name of its own").
var retracted = map[string]string{
	"rev17-hpe-proliant-dl320-gen12-small.json":  "5c0538dc3943811d0715e41a9181c8fe0cd37d91ace693cb9d512b37836cde42",
	"rev17-hpe-proliant-dl320-gen12-medium.json": "fdfcd12885f77c45bb9d71308e3e41857ba5182f55a9c2f85e5ce7c9e0809f30",
	"rev17-hpe-proliant-dl320-gen12-large.json":  "2b7adb93a9c67c07809697dae26cf74407c92d5a0d89ec5409456129721b915a",
}

// replaceRetracted puts the carried version in place of a retracted policy the directory holds byte for byte. A
// file the owner changed is left as it is.
func replaceRetracted() {
	for _, f := range publishedPolicies() {
		name := publishedName(f)
		bad, ok := retracted[name]
		if !ok {
			continue
		}
		dst := filepath.Join(policyDir(), name)
		got, err := os.ReadFile(dst)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(got)) != bad {
			continue
		}
		b, err := published.ReadFile(f)
		if err == nil {
			err = os.WriteFile(dst, b, 0o600)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "note: the retracted launch policy %s could not be replaced: %v\n", dst, err)
		}
	}
}

// publishedRevision is "rev<N>" of a carried policy's path.
func publishedRevision(f string) string {
	return strings.SplitN(strings.TrimPrefix(f, "policies/"), "/", 2)[0]
}

// heldSize says whether the policy directory holds, under its published
// name and byte for byte, a carried policy of f's image revision and size
// for another machine model.
func heldSize(carried []string, f string) bool {
	rev, size := publishedRevision(f), path.Base(f)
	for _, c := range carried {
		if c == f || publishedRevision(c) != rev || path.Base(c) != size {
			continue
		}
		want, err := published.ReadFile(c)
		if err != nil {
			continue
		}
		if got, err := os.ReadFile(filepath.Join(policyDir(), publishedName(c))); err == nil && bytes.Equal(got, want) {
			return true
		}
	}
	for c, sum := range superseded {
		if publishedRevision(c) != rev || path.Base(c) != size {
			continue
		}
		if got, err := os.ReadFile(filepath.Join(policyDir(), publishedName(c))); err == nil && fmt.Sprintf("%x", sha256.Sum256(got)) == sum {
			return true
		}
	}
	return false
}

// heldSuperseded says whether f is a shape policy (cpu.json) whose image
// revision and machine model the policy directory already accepts through one
// of the per-size files it supersedes, byte for byte.
func heldSuperseded(f string) bool {
	if path.Base(f) != "cpu.json" {
		return false
	}
	for c, sum := range superseded {
		if path.Dir(c) != path.Dir(f) {
			continue
		}
		if got, err := os.ReadFile(filepath.Join(policyDir(), publishedName(c))); err == nil && fmt.Sprintf("%x", sha256.Sum256(got)) == sum {
			return true
		}
	}
	return false
}

var superseded = map[string]string{
	"policies/rev17/generic/small.json":  "80ee8707e52bbcada5ca643d2d9a6392809d6cd42e042f585861821725cd804a",
	"policies/rev17/generic/medium.json": "21075e9205a7a7039ad04edf3ed0ac54707396e197a3e53e0f6268bdca2dee87",
	"policies/rev17/generic/large.json":  "1e3de67186ae1d1fce32d1336438883181df66bf992a81fd219a834b31d4b182",
}

func publishedName(f string) string {
	return strings.ReplaceAll(strings.TrimPrefix(f, "policies/"), "/", "-")
}

// addPublished puts the carried policies in the policy directory, each as
// rev<N>-<model>-<size>.json.
func addPublished(files []string) error {
	if err := os.MkdirAll(policyDir(), 0o700); err != nil {
		return err
	}
	for _, f := range files {
		b, err := published.ReadFile(f)
		if err != nil {
			return err
		}
		dst := filepath.Join(policyDir(), publishedName(f))
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return err
		}
		if _, err := attest.LoadPolicy(dst); err != nil {
			os.Remove(dst)
			return fmt.Errorf("the carried policy %s: %v", f, err)
		}
	}
	fmt.Fprintf(os.Stderr, "Accepted %d published launch policies (%s policy list shows them).\n", len(files), prog)
	return nil
}

// choose asks for one of options by number; Enter is the first.
func choose(q string, options []string) int {
	fmt.Fprintln(os.Stderr, q)
	for i, o := range options {
		def := ""
		if i == 0 {
			def = " (default)"
		}
		fmt.Fprintf(os.Stderr, "  %d) %s%s\n", i+1, o, def)
	}
	for {
		a := askLine("Choose [1]: ")
		if a == "" {
			return 0
		}
		for i := range options {
			if a == fmt.Sprint(i+1) {
				return i
			}
		}
	}
}

// yesNo asks a question whose default is yes.
func yesNo(q string) bool {
	for {
		switch strings.ToLower(askLine(q + " [Y/n]: ")) {
		case "", "y", "yes":
			return true
		case "n", "no":
			return false
		}
	}
}

// askLine reads one line from stdin a byte at a time, so that nothing
// after it is taken from what the passphrase prompts read.
func askLine(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	var b []byte
	one := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(one)
		if n == 1 && one[0] != '\n' {
			b = append(b, one[0])
			continue
		}
		if n == 1 || err != nil {
			if err != nil && len(b) == 0 {
				fmt.Fprintln(os.Stderr)
				os.Exit(1)
			}
			return strings.TrimSpace(string(b))
		}
	}
}

// givenFlag tells whether -name or --name (=VALUE or not) is among args.
func givenFlag(args []string, name string) bool {
	for _, a := range args[1:] {
		f, _, _ := strings.Cut(a, "=")
		if f == "-"+name || f == "--"+name {
			return true
		}
	}
	return false
}

// flagValue is the value of -name VALUE or -name=VALUE among args.
func flagValue(args []string, name string) string {
	for i, a := range args[1:] {
		if a == "--" {
			break
		}
		f, v, has := strings.Cut(a, "=")
		if f != "-"+name && f != "--"+name {
			continue
		}
		if has {
			return v
		}
		if i+2 < len(args) {
			return args[i+2]
		}
	}
	return ""
}

func keyFileMissing(args []string) bool {
	for i, a := range args {
		if a == "--" {
			return false
		}
		if (a == "-i" || a == "--i") && (i+1 == len(args) || args[i+1] == "--") {
			return true
		}
	}
	return false
}

func helpAsked(args []string) bool {
	return givenFlag(args, "h") || givenFlag(args, "help")
}
