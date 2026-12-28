package keycmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"pgregory.net/rapid"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func TestPBTAKeyOpensWithWhatItWasMadeWith(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the commands are sh's")
	}
	in, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	was, tool := os.Stdin, ownerkey.Tool
	os.Stdin, ownerkey.Tool = in, "trajrl"
	defer func() { os.Stdin, ownerkey.Tool, ownerkey.PassphraseCmd = was, tool, ""; in.Close() }()
	dir := t.TempDir()
	t.Setenv(ownerkey.PassphraseFileEnv, "")
	t.Setenv(ownerkey.PassphraseCmdEnv, "")
	rapid.Check(t, func(rt *rapid.T) {
		given := false
		give := func(what string) string {
			if !rapid.Bool().Draw(rt, what) {
				return ""
			}
			given = true
			f := filepath.Join(dir, what)
			if err := os.WriteFile(f, []byte("passphrase of "+what+"\n"), 0o600); err != nil {
				rt.Fatal(err)
			}
			return f
		}
		cat := func(f string) string {
			if f == "" {
				return ""
			}
			return "cat '" + f + "'"
		}
		o := &opts{passFile: give("flag file"), keyPath: "owner.key"}
		ownerkey.PassphraseCmd = cat(give("flag command"))
		os.Setenv(ownerkey.PassphraseFileEnv, give("file variable"))
		os.Setenv(ownerkey.PassphraseCmdEnv, cat(give("command variable")))
		made, err1 := passphrase(o, true)
		opened, err2 := passphrase(o, false)
		if (err1 == nil) != given || (err2 == nil) != given || string(made) != string(opened) {
			rt.Fatalf("made with %q (%v), opened with %q (%v)", made, err1, opened, err2)
		}
	})
}
