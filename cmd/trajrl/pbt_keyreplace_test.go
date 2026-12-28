package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

type fakeBox struct {
	key          string
	data, staged string
	next         string
	running, up  bool
}

// Whatever step fails, and whether or not it had taken effect, NAME is a
// sandbox with everything the owner had; the old sandbox is never changed or
// removed; and success means NAME runs under the new key.
func TestPropReplaceLosesNothing(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		failAt := rapid.IntRange(0, 24).Draw(t, "failAt")
		failMore := rapid.IntRange(0, 1).Draw(t, "failMore")
		effect := rapid.Bool().Draw(t, "effect")
		short := rapid.Bool().Draw(t, "short")
		boxes := map[string]*fakeBox{"box": {key: "was", data: "mine", running: true, up: true}}
		orig := boxes["box"]
		n := 0
		var ran []string
		do := func(what string, act func() error) error {
			n++
			ran = append(ran, what)
			fail := failAt > 0 && n >= failAt && n <= failAt+failMore
			if fail && !effect {
				return errors.New("injected")
			}
			if err := act(); err != nil {
				return err
			}
			if fail {
				return errors.New("injected late")
			}
			return nil
		}
		r := replacement{name: "box", offer: "m:1c2g", was: "was", dir: "new"}
		op := replaceOps{
			say: func(string, ...any) {},
			trajrl: func(dir string, args ...string) error {
				return do(strings.Join(args, " "), func() error {
					if args[0] == "new" {
						boxes[args[1]] = &fakeBox{key: dir, running: true, up: true}
						return nil
					}
					b := boxes[args[1]]
					if b == nil {
						return errors.New("no such sandbox")
					}
					if b.key != dir {
						return errors.New("wrong key for " + args[1])
					}
					switch args[0] {
					case "restart", "start":
						b.running, b.up = true, true
						if b.next != "" {
							b.data, b.next = b.next, ""
						}
					case "stop":
						b.running = false
					case "verify":
						if !b.running {
							return errors.New("not running")
						}
					case "rename":
						if b.running || boxes[args[2]] != nil {
							return errors.New("cannot rename")
						}
						delete(boxes, args[1])
						boxes[args[2]] = b
					default:
						t.Fatalf("it ran %v", args)
					}
					return nil
				})
			},
			remote: func(name, script string) (out string, err error) {
				err = do("remote "+name, func() error {
					b := boxes[name]
					if b == nil || !b.running {
						return errors.New("not running")
					}
					switch strings.TrimPrefix(script, replaceMount) {
					case replaceBase:
						out = "base 3 4\n"
					case replaceQuiet + "count":
						b.up = false
						out = "3 4\n"
					case replaceSwap:
						b.next, b.staged = b.staged, ""
					case replaceTidy:
						if b.data != "mine" {
							t.Fatal("tidied before the data was in place")
						}
					default:
						t.Fatalf("unknown script %q", script)
					}
					return nil
				})
				return out, err
			},
			carry: func(from, _, to, _ string) (out string, err error) {
				err = do("carry", func() error {
					if boxes[from].up {
						t.Fatal("copied while its services ran")
					}
					boxes[to].staged, out = "mine", "3 4\n"
					if short {
						boxes[to].staged, out = "mi", "3 2\n"
					}
					return nil
				})
				return out, err
			},
		}
		err := r.run(op, "base")
		if orig.key != "was" || orig.data != "mine" {
			t.Fatalf("the old sandbox changed: %+v", *orig)
		}
		if !slices.ContainsFunc([]string{"box", "box-old"}, func(s string) bool { return boxes[s] == orig }) {
			t.Fatalf("the old sandbox is gone: %v", ran)
		}
		if err != nil && failAt == 0 && !short {
			t.Fatalf("nothing failed, yet: %v", err)
		}
		if failMore == 0 && boxes["box"] == nil {
			t.Fatalf("one failure, and box is gone: %v after %v", err, ran)
		}
		if err == nil {
			if b := boxes["box"]; b == nil || b.key != "new" || b.data != "mine" || !b.running || orig.running {
				t.Fatalf("success, but box is %+v after %v", b, ran)
			}
			return
		}
		var e replaceError
		if !errors.As(err, &e) || e.next == "" && len(boxes) > 1 && !strings.Contains(e.msg, "rm box-new") {
			t.Fatalf("no next step: %v", err)
		}
		if b := boxes["box"]; b == nil {
			if !strings.Contains(e.msg, "box-old") || boxes["box-new"] == nil || boxes["box-new"].data != "mine" {
				t.Fatalf("box is nowhere: %v after %v", err, ran)
			}
		} else if b.data != "mine" {
			t.Fatalf("box has not what the owner had: %v after %v", err, ran)
		} else if b == orig && !orig.up && !strings.Contains(e.msg, "start box") {
			t.Fatalf("its services are down and it does not say so: %v", err)
		}
	})
}

// What a sandbox gets is what the other had, byte for byte, with its own SSH
// host keys and ID and nothing else of its own.
func TestPropReplaceCarriesTheTree(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the scripts run in a sandbox")
	}
	rapid.Check(t, func(t *rapid.T) {
		dir, err := os.MkdirTemp("", "replace")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		from, to := filepath.Join(dir, "a"), filepath.Join(dir, "b")
		put := func(root, name, text string) {
			p := filepath.Join(root, name)
			os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(text), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		own := []string{"upper/etc/ssh/ssh_host_ed25519_key", "upper/etc/ssh/ssh_host_ed25519_key.pub", "upper/var/lib/tdx-sandbox/sandbox-id", "upper/var/lib/tdx-sandbox/keys.json"}
		for _, root := range []string{from, to} {
			for _, p := range []string{"var-lib-docker", "var-lib-containers", "var-lib-containerd"} {
				os.MkdirAll(filepath.Join(root, p), 0o700)
			}
			for _, f := range own {
				put(root, f, root+f)
			}
			put(root, "var/lib/tdx-sandbox/boot-epoch", root)
		}
		leaks := []string{"upper/etc/ssh/ssh_host_rsa_key", "upper/var/lib/tdx-sandbox/share/key", "upper/var/lib/tdx-sandbox/web-names",
			"upper/var/lib/caddy/.local/share/caddy/certificates/box.key"}
		for _, f := range leaks {
			put(from, f, "leaked")
		}
		const begin, end = "# sbx-keys begin\n", "# sbx-keys end\n"
		keyFiles := []string{"upper/root/.ssh/authorized_keys", "upper/home/dev/.ssh/authorized_keys"}
		before := rapid.SampledFrom([]string{"", "mine-1\n"}).Draw(t, "before")
		after := rapid.SampledFrom([]string{"", "mine-2\n"}).Draw(t, "after")
		for _, f := range keyFiles {
			put(from, f, before+begin+"colleague of the old\n"+end+after)
			put(to, f, begin+"colleague of the new\n"+end)
		}
		put(to, "upper/etc/only-in-the-new-one", "x")
		tops := rapid.SampledFrom([]string{"upper", "upper/etc", "upper/home/a b", "var-lib-docker", "var-lib-containers/x"})
		for i := range rapid.IntRange(0, 6).Draw(t, "files") {
			p := filepath.Join(tops.Draw(t, "top"), fmt.Sprintf("f%d%s", i, rapid.SampledFrom([]string{"", " x", "é", "\n", "-r"}).Draw(t, "odd")))
			put(from, p, rapid.StringN(0, 50, -1).Draw(t, "text"))
			os.Chmod(filepath.Join(from, p), rapid.SampledFrom([]fs.FileMode{0o600, 0o755, 0o444, 0o755 | fs.ModeSetuid}).Draw(t, "mode"))
			if rapid.Bool().Draw(t, "link") {
				os.Symlink("f/gone", filepath.Join(from, p)+"l")
				os.Link(filepath.Join(from, p), filepath.Join(from, p)+"h")
			}
		}
		sh := func(root, script string, in []byte) []byte {
			cmd := exec.Command("sh", "-c", "set -e; cd '"+root+"'; "+replaceParts+script)
			var out, errb bytes.Buffer
			cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &out, &errb
			if err := cmd.Run(); err != nil {
				t.Fatalf("%v: %s", err, &errb)
			}
			return out.Bytes()
		}
		tree := func(root string) map[string]string {
			m := map[string]string{}
			filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				rel, _ := filepath.Rel(root, p)
				if err != nil || rel == "." || slices.Contains(own, rel) || strings.HasPrefix(rel, "replace-") {
					return err
				}
				i, _ := d.Info()
				text := ""
				if d.Type().IsRegular() {
					b, _ := os.ReadFile(p)
					text = string(b)
				} else if d.Type() == fs.ModeSymlink {
					text, _ = os.Readlink(p)
				}
				m[rel] = i.Mode().String() + text
				return nil
			})
			return m
		}
		want := tree(from)
		for p := range want {
			if slices.Contains(leaks, p) || strings.HasPrefix(p, "upper/var/lib/tdx-sandbox/") || strings.HasPrefix(p, "upper/var/lib/caddy/.local/share/caddy") {
				delete(want, p)
			}
		}
		for _, f := range keyFiles {
			want[f] = fs.FileMode(0o640).String() + before + after + begin + "colleague of the new\n" + end
		}
		want["var/lib/tdx-sandbox/boot-epoch"] = tree(to)["var/lib/tdx-sandbox/boot-epoch"]
		sent := sh(from, "count", nil)
		got := sh(to, replaceReceive, sh(from, replaceSend, nil))
		if string(sent) != string(got) {
			t.Fatalf("counted %q and %q", sent, got)
		}
		sh(to, replaceSwap, nil)
		sh(to, replaceTidy, nil)
		if left, _ := filepath.Glob(filepath.Join(to, "replace-*")); len(left) > 0 {
			t.Fatalf("left behind: %v", left)
		}
		have := tree(to)
		for p := range want {
			if want[p] != have[p] {
				t.Fatalf("%q: %q became %q", p, want[p], have[p])
			}
		}
		for p := range have {
			if _, ok := want[p]; !ok {
				t.Fatalf("%q was not there", p)
			}
		}
		for _, f := range own {
			if b, _ := os.ReadFile(filepath.Join(to, f)); string(b) != to+f {
				t.Fatalf("%s is not its own: %q", f, b)
			}
		}
	})
}

// The new sandbox is on a free confidential machine of the same shape whose
// disk holds the old one's, and no such machine is cheaper.
func TestPropReplacementOffer(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		yes, no := true, false
		all := rapid.SliceOfN(rapid.Custom(func(t *rapid.T) replaceOffer {
			d := rapid.IntRange(20, 40).Draw(t, "default")
			return replaceOffer{ID: rapid.StringN(1, 4, -1).Draw(t, "id"), VCPUs: rapid.SampledFrom([]int{1, 1, 1, 2}).Draw(t, "cpu"), Memory: rapid.SampledFrom([]int{2, 2, 2, 3}).Draw(t, "mem"),
				GPUs: rapid.SampledFrom([]int{0, 0, 0, 1}).Draw(t, "gpus"), PerHour: rapid.SampledFrom([]float64{.01, .02, .03}).Draw(t, "price"),
				Free: rapid.SampledFrom([]int{0, 1, 2, 3}).Draw(t, "free"), Default: d, Max: d + rapid.SampledFrom([]int{0, 0, 10}).Draw(t, "more"),
				Confidential: rapid.SampledFrom([]*bool{nil, &yes, &no}).Draw(t, "tdx")}
		}), 0, 8).Draw(t, "offers")
		disk := rapid.IntRange(16, 45).Draw(t, "disk")
		fits := func(o replaceOffer) bool {
			return o.VCPUs == 1 && o.Memory == 2 && o.GPUs == 0 && o.Confidential != &no && o.Free > 0 && (o.Default >= disk || o.Max >= disk)
		}
		got, ask, ok := replacementOffer(all, 1, 2, disk)
		if ok != slices.ContainsFunc(all, fits) {
			t.Fatalf("found %v among %+v", ok, all)
		}
		if !ok {
			return
		}
		if !fits(got) || slices.ContainsFunc(all, func(o replaceOffer) bool { return fits(o) && o.PerHour < got.PerHour }) {
			t.Fatalf("took %+v of %+v", got, all)
		}
		if ask == 0 && got.Default < disk || ask != 0 && (ask != disk || got.Default == got.Max) {
			t.Fatalf("asks for %d of %+v, needs %d", ask, got, disk)
		}
	})
}
