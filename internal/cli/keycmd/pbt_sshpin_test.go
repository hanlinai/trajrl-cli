package keycmd

import (
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

func TestPBTTheMirrorDoesNotDependOnHowTheDirectoryIsSpelled(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	rapid.Check(t, func(rt *rapid.T) {
		at := filepath.Join(home, rapid.SampledFrom([]string{"", "a", "a/b"}).Draw(rt, "working directory"))
		own := filepath.Join(home, rapid.SampledFrom([]string{"agent", "a/agent", "a/b"}).Draw(rt, "own"))
		dir := filepath.Join(home, rapid.SampledFrom([]string{"agent", "a/agent", "a/b"}).Draw(rt, "dir"))
		if err := os.MkdirAll(at, 0o700); err != nil {
			rt.Fatal(err)
		}
		t.Chdir(at)
		t.Setenv("SBXKEY_DIR", own)
		rel, err := filepath.Rel(at, dir)
		if err != nil {
			rt.Fatal(err)
		}
		given := rapid.SampledFrom([]string{dir, dir + "/", rel, "./" + rel, "./" + rel + "/."}).Draw(rt, "spelled")
		var p sshPin
		if err := p.resolve(given); err != nil {
			rt.Fatal(err)
		}
		if (p.mirror != "") != (dir == own) {
			rt.Fatalf("in %s, -dir %s of own %s: mirror %q", at, given, own, p.mirror)
		}
	})
}
