package ownerkey

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func TestPBTThePassphraseComesFromTheFirstPlaceGiven(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the commands are sh's")
	}
	dir := t.TempDir()
	defer func() { PassphraseCmd, Setting = "", nil }()
	in, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stdin
	os.Stdin = in
	defer func() { os.Stdin = was; in.Close() }()
	tool := Tool
	defer func() { Tool = tool }()
	secret := rapid.StringMatching(`[ -~é]{0,20}[!-~]`)
	rapid.Check(t, func(rt *rapid.T) {
		Tool = rapid.SampledFrom([]string{"trajrl", "trajrl", "sbxkey"}).Draw(rt, "tool")
		place := func(name string) (path, text string) {
			text = secret.Draw(rt, name)
			path = filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(text+rapid.SampledFrom([]string{"", "\n", "\r\n"}).Draw(rt, name+" end")), 0o600); err != nil {
				rt.Fatal(err)
			}
			return
		}
		want, bad, decided := "", false, false
		take := func(text string, wrong bool) {
			if !decided {
				want, bad, decided = text, wrong, true
			}
		}
		command := func(name string) string {
			path, text := place(name)
			how := rapid.SampledFrom([]string{"prints", "prints", "prints", "fails", "is silent"}).Draw(rt, name+" how")
			take(text, how != "prints")
			switch how {
			case "fails":
				return "cat '" + path + "'; exit 3"
			case "is silent":
				return "echo"
			}
			return "cat '" + path + "'"
		}
		passFile := ""
		if rapid.Bool().Draw(rt, "-passphrase-file") {
			var text string
			passFile, text = place("flag-file")
			take(text, false)
		}
		PassphraseCmd = ""
		if Tool != "sbxkey" && rapid.Bool().Draw(rt, "-passphrase-cmd") {
			PassphraseCmd = command("flag-cmd")
		}
		os.Unsetenv(PassphraseFileEnv)
		if rapid.Bool().Draw(rt, "file in the environment") {
			path, text := place("env-file")
			take(text, false)
			os.Setenv(PassphraseFileEnv, path)
		}
		os.Unsetenv(PassphraseCmdEnv)
		if rapid.Bool().Draw(rt, "command in the environment") {
			before := decided
			os.Setenv(PassphraseCmdEnv, command("env-cmd"))
			if Tool == "sbxkey" && !before {
				want, bad, decided = "", false, false
			}
		}
		Setting = nil
		settingFails := false
		if Tool != "sbxkey" && rapid.Bool().Draw(rt, "a setting") {
			set, fails := rapid.Bool().Draw(rt, "set"), rapid.Bool().Draw(rt, "its place fails")
			text := secret.Draw(rt, "setting")
			if set {
				settingFails = fails && !decided
				take(text, fails)
			}
			Setting = func(d string, terminal bool) ([]byte, bool, error) {
				if d != dir || terminal {
					rt.Errorf("asked for %q, terminal %v", d, terminal)
				}
				if set && fails {
					return nil, true, os.ErrPermission
				}
				return []byte(text), set, nil
			}
		}
		got, err := Passphrase(dir, passFile, "")
		switch {
		case settingFails && !errors.Is(err, os.ErrPermission):
			rt.Fatalf("the place of the setting failed: %v", err)
		case !decided && (err != ErrNeedsPassphrase || strings.Contains(err.Error(), "-cmd") != (Tool != "sbxkey")):
			rt.Fatalf("%s, nothing given: %v", Tool, err)
		case decided && bad && (err == nil || len(want) > 3 && strings.Contains(err.Error(), want)):
			rt.Fatalf("a command that failed or printed nothing: %q, %v", got, err)
		case decided && !bad && (err != nil || string(got) != want):
			rt.Fatalf("got %q, %v; the first place says %q", got, err, want)
		}
	})
	os.Unsetenv(PassphraseFileEnv)
	os.Unsetenv(PassphraseCmdEnv)
}
