package passsource

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// fakeFido is libfido2's tools with a security key a file in keys/: its
// content is what it adds to what it signs, untouched one nobody touches.
const fakeFido = `#!/bin/sh
cd "$(dirname "$0")"
sum() { printf '%s' "$1" | openssl dgst -sha256 -binary | base64; }

case "$(basename "$0") $1" in
"fido2-token -L") for k in keys/*; do [ ! -e "$k" ] || echo "$k: vendor=0x1050, product=0x0407 (x)"; done;;
"fido2-token -I") echo "extension strings: credProtect, hmac-secret";;
"fido2-cred -M") dev=$3; read cdh; read rp; read name; read user; [ ! -e "untouched" ] || { echo "fido2-cred: FIDO_ERR_ACTION_TIMEOUT" >&2; exit 1; }
	printf '%s\n%s\npacked\nauth\n%s\nsig\n' "$cdh" "$rp" "$(sum "$(cat $dev)$rp" | cut -c1-20)$(sum "$user" | cut -c1-20)";;
"fido2-assert -G") dev=$3; read cdh; read rp; read cred; read salt
	[ ! -e imposter ] || { printf 'c\nr\na\ns\n%s\n' "$(sum "another secret $salt")"; exit; }
	[ "$(echo "$cred" | cut -c1-20)" = "$(sum "$(cat $dev)$rp" | cut -c1-20)" ] || { echo "fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS" >&2; exit 1; }
	[ ! -e "untouched" ] || { echo "fido2-assert: FIDO_ERR_ACTION_TIMEOUT" >&2; exit 1; }
	printf '%s\n%s\nauth\nsig\n%s\n' "$cdh" "$rp" "$(sum "$(cat $dev)$cred$salt")";;
*) exit 2;;
esac
`

// What a security key was set up with opens with that key touched, whatever
// else is plugged in, and with nothing else; the setting alone does not hold
// the passphrase; a failed set-up leaves the earlier setting.
func TestPBTASecurityKeyOpensWhatItSealed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the tools here are shell scripts")
	}
	bin := t.TempDir()
	for _, n := range []string{"fido2-token", "fido2-cred", "fido2-assert"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(fakeFido), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	plug := func(rt *rapid.T, keys []string, touched bool) {
		os.RemoveAll(filepath.Join(bin, "keys"))
		os.Mkdir(filepath.Join(bin, "keys"), 0o755)
		for _, k := range keys {
			if err := os.WriteFile(filepath.Join(bin, "keys", k), []byte("secret of "+k), 0o600); err != nil {
				rt.Fatal(err)
			}
		}
		os.Remove(filepath.Join(bin, "untouched"))
		if !touched {
			os.WriteFile(filepath.Join(bin, "untouched"), nil, 0o600)
		}
	}
	some := rapid.SampledFrom([][]string{{"b"}, {"a"}, {"b"}, {"a", "b"}, {"b", "c"}, {}, {"a", "b", "c"}})
	first := rapid.SampledFrom([][]string{{"b"}, {"b"}, {"a"}, {"b"}, {}, {"a", "b"}})
	often := rapid.SampledFrom([]bool{true, true, true, false})
	rapid.Check(t, func(rt *rapid.T) {
		dir := filepath.Join(bin, "dir")
		os.RemoveAll(dir)
		os.Mkdir(dir, 0o700)
		before := Source{From: Command, Ref: "earlier"}
		if err := Save(dir, before); err != nil {
			rt.Fatal(err)
		}
		pass := rapid.StringMatching(`[ -~é]{8,40}`).Draw(rt, "passphrase")
		right := often.Draw(rt, "the passphrase opens the key")
		keys, touched := first.Draw(rt, "plugged in"), often.Draw(rt, "touched")
		plug(rt, keys, touched)
		opens := func(p []byte) error {
			if !right || string(p) != pass {
				return os.ErrPermission
			}
			return nil
		}
		_, err := Set(dir, Source{From: FIDO2}, []byte(pass), nil, opens)
		if want := right && touched && len(keys) == 1; want != (err == nil) {
			rt.Fatalf("set with %v, touched %v, right %v: %v", keys, touched, right, err)
		}
		s, _, lerr := Load(dir)
		if lerr != nil {
			rt.Fatal(lerr)
		}
		if err != nil {
			if s != before {
				rt.Fatalf("a failed set-up left %+v", s)
			}
			return
		}
		if b, _ := os.ReadFile(Path(dir)); strings.Contains(string(b), pass) || strings.Contains(string(b), b64.EncodeToString([]byte(pass))) {
			rt.Fatalf("the setting holds the passphrase: %s", b)
		}
		mine := keys[0]
		keys, touched = some.Draw(rt, "plugged in later"), often.Draw(rt, "touched later")
		plug(rt, keys, touched)
		there := strings.Contains(strings.Join(keys, ""), mine)
		broken := rapid.SampledFrom([]string{"", "", "", "salt", "sealed", "imposter"}).Draw(rt, "broken")
		flip := func(v string) string {
			b, _ := b64.DecodeString(v)
			b[rapid.IntRange(0, len(b)-1).Draw(rt, "at")] ^= 1
			return b64.EncodeToString(b)
		}
		switch broken {
		case "salt":
			s.Salt = flip(s.Salt)
		case "sealed":
			s.Sealed = flip(s.Sealed)
		}
		os.Remove(filepath.Join(bin, "imposter"))
		if broken == "imposter" {
			os.WriteFile(filepath.Join(bin, "imposter"), nil, 0o600)
			defer os.Remove(filepath.Join(bin, "imposter"))
		}
		got, err := s.Read(rapid.Bool().Draw(rt, "terminal"), nil)
		if want := there && touched && broken == ""; want != (err == nil) || want && string(got) != pass || !want && got != nil {
			rt.Fatalf("made with %s, now %v, touched %v, broken %q: %q, %v", mine, keys, touched, broken, got, err)
		}
		if there && !touched && broken != "imposter" && !strings.Contains(err.Error(), "nobody touched") {
			rt.Fatalf("the right key is there and was not touched, but: %v", err)
		}
	})
}
