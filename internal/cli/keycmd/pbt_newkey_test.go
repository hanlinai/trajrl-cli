package keycmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func TestPBTNoKeyFileWithoutItsPassphraseKept(t *testing.T) {
	root, n := t.TempDir(), 0
	rapid.Check(t, func(rt *rapid.T) {
		dir, err := os.MkdirTemp(root, "key")
		if err != nil {
			rt.Fatal(err)
		}
		n++
		o := &opts{keyPath: filepath.Join(dir, "owner.key")}
		written := func() bool { _, err := os.Stat(o.keyPath); return err == nil }
		keepFails, savingFails, there := rapid.Bool().Draw(rt, "keeping fails"), rapid.Bool().Draw(rt, "saving fails"), rapid.Bool().Draw(rt, "a key is there")
		steps := ""
		if rapid.Bool().Draw(rt, "kept by a place") {
			o.keep = func() error {
				steps += "keep "
				if written() || there {
					rt.Fatal("a key file was there before")
				}
				if keepFails {
					return errors.New("no")
				}
				return nil
			}
		} else {
			keepFails = false
		}
		o.kept = func() error {
			steps += "saved"
			if !written() {
				rt.Fatal("the setting came before the key file")
			}
			if savingFails {
				return errors.New("no")
			}
			return nil
		}
		if there {
			os.WriteFile(o.keyPath, []byte("another key"), 0o600)
		}
		m, err := ownerkey.NewMaster()
		if err != nil {
			rt.Fatal(err)
		}
		err = writeKey(o, m, []byte("a passphrase of many characters"))
		if (err == nil) != (!keepFails && !savingFails && !there) {
			rt.Fatalf("%q: %v", steps, err)
		}
		b, _ := os.ReadFile(o.keyPath)
		if there && string(b) != "another key" || !there && keepFails && written() || !there && !keepFails && !written() {
			rt.Fatalf("%q: the key file: %q", steps, b)
		}
	})
}
