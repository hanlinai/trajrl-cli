package passsource

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
	"pgregory.net/rapid"
)

func TestPBTOnlyAPlaceThatOpensTheKeyIsKept(t *testing.T) {
	keyring.MockInit()
	root := t.TempDir()
	n := 0
	rapid.Check(t, func(rt *rapid.T) {
		n++
		dir := filepath.Join(root, strings.Repeat("d", n%50+1))
		os.RemoveAll(dir)
		if err := os.Mkdir(dir, 0o700); err != nil {
			rt.Fatal(err)
		}
		keyring.DeleteAll(service)
		entries := map[string]string{}
		if rapid.Bool().Draw(rt, "an older key's entry") {
			entries[dir] = "the passphrase of an older key"
			keyring.Set(service, dir, entries[dir])
		}
		const right = "the right passphrase of the key"
		opens := func(p []byte) error {
			if string(p) != right {
				return errors.New("does not open")
			}
			return nil
		}
		want, chosen := Source{From: Typed}, false
		for range rapid.IntRange(1, 6).Draw(rt, "choices") {
			from := rapid.SampledFrom([]string{Typed, BW, BWS, OnePass, Keychain, Command, "nowhere"}).Draw(rt, "from")
			s, good := Source{From: from}, from != "nowhere"
			switch from {
			case Keychain:
				s.Ref = dir
			case BW, BWS, OnePass, Command:
				s.Ref = rapid.SampledFrom([]string{"item", "my item", "--help", "", " ", "a\nb"}).Draw(rt, "ref")
				good = s.Ref == "item" || s.Ref == "my item" || s.Ref == "--help" && from == Command
			}
			pass := rapid.SampledFrom([]string{right, "a wrong one of twenty characters"}).Draw(rt, "passphrase")
			gives := rapid.SampledFrom([]string{"it", "it", "an error"}).Draw(rt, "gives")
			read := func(s Source) ([]byte, error) {
				if gives != "it" {
					return nil, errors.New("locked")
				}
				if s.From == Keychain {
					return s.Read(false, nil)
				}
				return []byte(pass), nil
			}
			switch from {
			case Typed:
				good = want.From == Typed || pass == right
			case Keychain:
				good = pass == right
			default:
				good = good && pass == right && gives == "it"
			}
			s, err := Set(dir, s, []byte(pass), read, opens)
			if (err == nil) != good {
				rt.Fatalf("%+v, passphrase %q, gives %s: %v", s, pass, gives, err)
			}
			if good {
				want, chosen = s, true
			}
			got, set, err := Load(dir)
			if err != nil || got != want || set != chosen {
				rt.Fatalf("after %+v (kept: %v): %+v, set %v, %v; want %+v", s, good, got, set, err, want)
			}
			if want.From == Keychain {
				entries[want.Ref] = right
			}
			for ref, had := range entries {
				if kept, err := keyring.Get(service, ref); err != nil || kept != had {
					rt.Fatalf("the setting is %+v; entry %s held %q, now %q, %v", want, ref, had, kept, err)
				}
			}
			files, _ := os.ReadDir(dir)
			for _, f := range files {
				b, _ := os.ReadFile(filepath.Join(dir, f.Name()))
				if f.Name() != "passphrase.json" || strings.Contains(string(b), pass) {
					rt.Fatalf("%s holds %q", f.Name(), b)
				}
			}
		}
	})
}

func TestPBTAPlaceGivesWhatItsToolHolds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the tools here are sh's")
	}
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	write := func(name, text string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	rapid.Check(t, func(rt *rapid.T) {
		pass := rapid.StringMatching(`[ -~é]{0,30}[!-~]`).Draw(rt, "passphrase")
		ref := rapid.StringMatching(`[a-zA-Z0-9$';&|:/][ -~]{0,20}`).Filter(func(s string) bool { return strings.TrimSpace(s) != "" }).Draw(rt, "ref")
		from := rapid.SampledFrom([]string{BW, BWS, OnePass}).Draw(rt, "from")
		terminal := rapid.Bool().Draw(rt, "terminal")
		out := pass
		if from == BWS {
			out = `{"object":"secret","id":"x","key":"k","value":"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(pass) + `","note":"n"}` + "\n"
		}
		write("out", out, 0o600)
		status := rapid.SampledFrom([]string{"0", "0", "1"}).Draw(rt, "status")
		t.Setenv(bwSession, "")
		write(from, "#!/bin/sh\n[ \"$1\" != unlock ] || { echo session; exit; }\nfor a; do printf '%s\\n' \"$a\"; done > '"+bin+"/args'\ncat '"+bin+"/out'\nexit "+status+"\n", 0o755)
		got, err := Source{From: from, Ref: ref}.Read(terminal, nil)
		if status == "0" && (err != nil || string(got) != pass) || status != "0" && (err == nil || got != nil || strings.Contains(err.Error(), pass) && len(pass) > 8) {
			rt.Fatalf("exit %s: %q, %v; it holds %q", status, got, err, pass)
		}
		b, _ := os.ReadFile(filepath.Join(bin, "args"))
		args := "\n" + string(b)
		if !strings.Contains(args, "\n"+ref+"\n") || from == BW && !strings.Contains(args, "\n--nointeraction\n") {
			rt.Fatalf("terminal %v: %s was asked %q for %q", terminal, from, args, ref)
		}
	})
}

// fakeBW is a vault: sessions/ holds what opens it, items/ an item a file,
// asked a line for each time the master password was asked for.
const fakeBW = `#!/bin/sh
cd "$(dirname "$0")"
open() { [ -n "$BW_SESSION" ] && [ -e "sessions/$BW_SESSION" ]; }
case "$1 $2" in
"unlock --check") open;;
"unlock --raw") echo x >> asked; [ ! -e refuse ] || exit 1; rm -f sessions/*; s=s$(wc -l < asked | tr -d ' '); : > sessions/$s; echo $s;;
"create item") open || exit 1; [ ! -e full ] || exit 1; id=id$(ls items | wc -l | tr -d ' '); base64 -d > items/$id; [ ! -e mangle ] || echo '"password":"another"' > items/$id; echo "{\"id\":\"$id\"}";;
"get password") open || exit 1; [ -e "items/$3" ] || exit 1; sed 's/.*"password":"\([^"]*\)".*/\1/' "items/$3";;
*) exit 2;;
esac
`

func TestPBTANewPassphraseIsKeptBesideTheOldOnes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the vault here is sh's")
	}
	keyring.MockInit()
	bin, dirs := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "bw"), []byte(fakeBW), 0o755); err != nil {
		t.Fatal(err)
	}
	n := 0
	rapid.Check(t, func(rt *rapid.T) {
		n++
		keyring.DeleteAll(service)
		for _, d := range []string{"sessions", "items"} {
			os.RemoveAll(filepath.Join(bin, d))
			os.Mkdir(filepath.Join(bin, d), 0o700)
		}
		flag := func(name string, on bool) {
			os.Remove(filepath.Join(bin, name))
			if on {
				os.WriteFile(filepath.Join(bin, name), nil, 0o600)
			}
		}
		flag("asked", true)
		kept := map[Source]string{}
		for i := range rapid.IntRange(1, 4).Draw(rt, "keys") {
			t.Setenv(bwSession, rapid.SampledFrom([]string{"", "stale"}).Draw(rt, "session"))
			before, _ := os.ReadFile(filepath.Join(bin, "asked"))
			dir := filepath.Join(dirs, rapid.SampledFrom([]string{"a", "b"}).Draw(rt, "dir"))
			os.MkdirAll(dir, 0o700)
			from := rapid.SampledFrom([]string{BW, Keychain}).Draw(rt, "from")
			refuse, full := rapid.IntRange(0, 4).Draw(rt, "refuse") == 0, rapid.IntRange(0, 4).Draw(rt, "full") == 0
			flag("refuse", refuse)
			flag("full", full)
			mangle := rapid.IntRange(0, 4).Draw(rt, "mangle") == 0
			flag("mangle", mangle)
			pass := rapid.StringMatching(`[A-Z2-7]{52}`).Draw(rt, "passphrase")
			s, err := Ready(from, dir)
			if closed := from == BW && refuse; closed != (err != nil) {
				rt.Fatalf("%s, refuse %v: ready: %v", from, refuse, err)
			}
			if err == nil && from == Keychain && rapid.Bool().Draw(rt, "another key is made meanwhile") {
				other := Source{From: Keychain, Ref: dir}
				if other, err = Keep(other, []byte("the other key's "+pass)); err != nil {
					rt.Fatal(err)
				}
				kept[other] = "the other key's " + pass
			}
			if err == nil {
				s, err = Keep(s, []byte(pass))
			}
			if bad := from == BW && (refuse || full || mangle); bad != (err != nil) {
				rt.Fatalf("key %d in %s: refuse %v, full %v, mangle %v: %v", i, from, refuse, full, mangle, err)
			}
			if err == nil {
				if was, twice := kept[s]; twice && was != pass {
					rt.Fatalf("%+v was given before", s)
				}
				kept[s] = pass
				if err := Save(dir, s); err != nil {
					rt.Fatal(err)
				}
				for range 2 {
					l, _, err := Load(dir)
					got, err2 := l.Read(true, nil)
					if err != nil || err2 != nil || string(got) != pass {
						rt.Fatalf("%+v: %q, %v, %v; want %q", l, got, err, err2, pass)
					}
				}
			}
			after, _ := os.ReadFile(filepath.Join(bin, "asked"))
			if asked := strings.Count(string(after), "x") - strings.Count(string(before), "x"); from == BW && asked != 1 || from != BW && asked != 0 {
				rt.Fatalf("%s: the master password was asked for %d times", from, asked)
			}
			flag("refuse", false)
			for s, want := range kept {
				if got, err := s.Read(true, nil); err != nil || string(got) != want {
					rt.Fatalf("after key %d, %+v: %q, %v; want %q", i, s, got, err, want)
				}
			}
		}
	})
}
