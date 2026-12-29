// Package passsource is the owner's setting of where the key file's
// passphrase comes from (#1146). It holds the place, never the passphrase,
// but for a security key (fido2.go), which opens what is sealed here.
package passsource

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
)

const (
	Typed    = "typed"
	BW       = "bw"
	BWS      = "bws"
	OnePass  = "op"
	Keychain = "keychain"
	Command  = "command"
	FIDO2    = "fido2"
)

const service = "trajrl"

type Source struct {
	From string `json:"from"`
	Ref  string `json:"ref,omitempty"`
	// Salt and Sealed are a security key's: Ref is its credential.
	Salt   string `json:"salt,omitempty"`
	Sealed string `json:"sealed,omitempty"`
	// PIN: the security key asks for its PIN too. Spare is a second security key that opens the same passphrase.
	PIN   bool  `json:"pin,omitempty"`
	Spare Spare `json:"spare,omitzero"`
}

type Spare struct {
	Ref    string `json:"ref"`
	Salt   string `json:"salt"`
	Sealed string `json:"sealed"`
	PIN    bool   `json:"pin,omitempty"`
}

func Path(dir string) string { return filepath.Join(dir, "passphrase.json") }

func (s Source) Check() error {
	switch s.From {
	case Typed:
		if s.Ref != "" {
			return errors.New("typed takes nothing after it")
		}
		return nil
	case BW, BWS, OnePass:
		if strings.HasPrefix(s.Ref, "-") {
			return fmt.Errorf("%q is not a name in %s", s.Ref, s.From)
		}
	case FIDO2:
		if s.Ref != "" && (s.Salt == "" || s.Sealed == "") {
			return errors.New("fido2 has no sealed passphrase")
		}
		if s.Spare != (Spare{}) && (s.Spare.Ref == "" || s.Spare.Salt == "" || s.Spare.Sealed == "" || strings.ContainsAny(s.Spare.Ref, "\x00\r\n")) {
			return errors.New("the spare security key has no sealed passphrase")
		}
	case Keychain, Command:
	default:
		return fmt.Errorf("%q is not one of typed, bw, bws, op, keychain, fido2, command", s.From)
	}
	if strings.TrimSpace(s.Ref) == "" || strings.ContainsAny(s.Ref, "\x00\r\n") {
		return fmt.Errorf("%s needs one line that says which", s.From)
	}
	return nil
}

func (s Source) String() string {
	switch s.From {
	case BW:
		return "Bitwarden, item " + s.Ref
	case BWS:
		return "Bitwarden Secrets Manager, secret " + s.Ref
	case OnePass:
		return "1Password, " + s.Ref
	case Keychain:
		return "the system keychain"
	case FIDO2:
		n := "a security key"
		if s.PIN {
			n += " and its PIN"
		}
		if s.Spare.Ref != "" {
			n += ", or the spare one"
			if s.Spare.PIN {
				n += " and its PIN"
			}
		}
		return n
	case Command:
		return "the command " + s.Ref
	}
	return "typed each time"
}

// Load is the setting in the key directory dir; set is false without one.
func Load(dir string) (s Source, set bool, err error) {
	path := Path(dir)
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Source{From: Typed}, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return s, true, fmt.Errorf("%s can be written by others (mode %04o)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return s, true, err
	}
	if err = json.Unmarshal(b, &s); err == nil {
		err = s.Check()
	}
	if err != nil {
		return s, true, fmt.Errorf("%s: %w", path, err)
	}
	return s, true, nil
}

// Forget takes the setting of dir away: its key file is a new one.
func Forget(dir string) error {
	if err := os.Remove(Path(dir)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Save writes the setting of the key directory dir.
func Save(dir string, s Source) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "passphrase")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), Path(dir))
}

func (s Source) argv() []string {
	switch s.From {
	case BW:
		return []string{"bw", "get", "password", s.Ref, "--nointeraction"}
	case BWS:
		return []string{"bws", "secret", "get", s.Ref, "--output", "json", "--color", "no"}
	case OnePass:
		return []string{"op", "read", s.Ref}
	}
	return nil
}

// unlockBW leaves BW_SESSION set to a session that opens the vault, for this
// process: bw asks for the master password on the terminal, once.
func unlockBW() error {
	if os.Getenv(bwSession) != "" && exec.Command("bw", "unlock", "--check", "--nointeraction").Run() == nil {
		return nil
	}
	c := exec.Command("bw", "unlock", "--raw")
	c.Stdin, c.Stderr = os.Stdin, os.Stderr
	b, err := c.Output()
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		fmt.Fprintln(os.Stderr)
		return errors.New("the Bitwarden vault is not open: sign in with bw login, or try again")
	}
	return os.Setenv(bwSession, string(bytes.TrimSpace(b)))
}

const bwSession = "BW_SESSION"

// Ready gets a place ready to keep a new passphrase, and says where it will be.
func Ready(from, dir string) (Source, error) {
	switch from {
	case BW:
		if err := unlockBW(); err != nil {
			return Source{}, err
		}
		host, _ := os.Hostname()
		return Source{From: BW, Ref: strings.TrimSpace("trajrl owner key " + host + " " + time.Now().Format("2006-01-02 15:04:05"))}, nil
	case Keychain:
		err := waitFor(true, func() error {
			const probe, text = "can trajrl write here", "yes"
			if err := keyring.Set(service, probe, text); err != nil {
				return err
			}
			defer keyring.Delete(service, probe)
			got, err := keyring.Get(service, probe)
			if err == nil && got != text {
				err = errors.New("it does not keep what it is given")
			}
			return err
		})
		if err != nil {
			return Source{}, fmt.Errorf("the system keychain cannot be used now (on a Mac over SSH it is locked: run security unlock-keychain first): %w", err)
		}
		return Source{From: Keychain, Ref: dir}, nil
	case FIDO2:
		_, err := fidoReady()
		return Source{From: FIDO2}, err
	}
	return Source{}, fmt.Errorf("trajrl keeps nothing in %q", from)
}

// addEntry keeps pass under ref, or ref (2) and so on when another passphrase
// is there: one may be the only copy of an older key's.
func addEntry(ref, pass string) (string, error) {
	for i, name := 1, ref; ; {
		got, err := keyring.Get(service, name)
		switch {
		case errors.Is(err, keyring.ErrNotFound):
			return name, keyring.Set(service, name, pass)
		case err != nil || got == pass:
			return name, err
		}
		i++
		name = fmt.Sprintf("%s (%d)", ref, i)
	}
}

// Keep puts pass in the place Ready gave and reads it back. The source it
// returns finds that entry and no other.
func Keep(s Source, pass []byte) (Source, error) {
	switch s.From {
	case BW:
		item, err := json.Marshal(map[string]any{"type": 1, "name": s.Ref, "favorite": false, "reprompt": 0, "fields": []any{},
			"organizationId": nil, "folderId": nil, "notes": "Opens this machine's trajrl owner key file. Made by trajrl.",
			"login": map[string]any{"uris": []any{}, "username": nil, "password": string(pass), "totp": nil}})
		if err != nil {
			return s, err
		}
		c := exec.Command("bw", "create", "item", "--nointeraction")
		c.Stdin, c.Stderr = strings.NewReader(base64.StdEncoding.EncodeToString(item)), os.Stderr
		b, err := c.Output()
		if err != nil {
			fmt.Fprintln(os.Stderr)
			return s, fmt.Errorf("bw did not keep the passphrase: %w", err)
		}
		var made struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &made); err != nil || made.ID == "" {
			return s, errors.New("bw did not say which item it made")
		}
		s.Ref = made.ID
	case Keychain:
		err := waitFor(true, func() (err error) {
			s.Ref, err = addEntry(s.Ref, string(pass))
			return err
		})
		if err != nil {
			return s, fmt.Errorf("the system keychain of this machine cannot be used: %w", err)
		}
	case FIDO2:
		var err error
		if s, err = fidoKeep(s, pass); err != nil {
			return s, err
		}
	default:
		return s, fmt.Errorf("trajrl keeps nothing in %q", s.From)
	}
	got, err := s.Read(false, nil)
	defer clear(got)
	if err != nil {
		return s, err
	}
	if !bytes.Equal(got, pass) {
		return s, fmt.Errorf("%s gave back another passphrase than it was given", s)
	}
	return s, nil
}

// Read asks the place for the passphrase. With terminal, the tool may ask
// the person there, as bw does for the master password of a locked vault.
func (s Source) Read(terminal bool, run func(command string) ([]byte, error)) ([]byte, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	var p []byte
	switch s.From {
	case Typed:
		return nil, errors.New("the passphrase is typed")
	case Command:
		return run(s.Ref)
	case Keychain:
		var v string
		err := waitFor(terminal, func() (err error) {
			v, err = keyring.Get(service, s.Ref)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("the system keychain of this machine cannot be used: %w", err)
		}
		p = []byte(v)
	case FIDO2:
		var err error
		if p, err = fidoRead(s); err != nil {
			return nil, err
		}
	default:
		if s.From == BW && terminal {
			if err := unlockBW(); err != nil {
				return nil, err
			}
		}
		a := s.argv()
		c := exec.Command(a[0], a[1:]...)
		c.Stderr = os.Stderr
		if terminal {
			c.Stdin = os.Stdin
		}
		b, err := c.Output()
		if err != nil {
			clear(b)
			fmt.Fprintln(os.Stderr)
			return nil, fmt.Errorf("%s gave no passphrase: %w", a[0], err)
		}
		if s.From == BWS {
			var v struct {
				Value string `json:"value"`
			}
			err := json.Unmarshal(b, &v)
			clear(b)
			if err != nil {
				return nil, errors.New("bws did not answer with a secret")
			}
			b = []byte(v.Value)
		}
		p = bytes.TrimRight(b, "\r\n")
	}
	if len(p) == 0 {
		return nil, fmt.Errorf("%s has an empty passphrase", s)
	}
	return p, nil
}

// Set makes s the setting of dir once what it gives opens the key. For the
// keychain and a security key, pass is kept there first; typed needs pass too when a place has
// had it so far, as the owner may never have seen it. A failure leaves the
// earlier setting, and nothing kept in the keychain is ever changed or
// deleted.
func Set(dir string, s Source, pass []byte, read func(Source) ([]byte, error), opens func([]byte) error) (Source, error) {
	keeps := s.From == Keychain || s.From == FIDO2
	if err := s.Check(); err != nil && s.From != FIDO2 {
		return s, err
	}
	old, _, err := Load(dir)
	if keeps || s.From == Typed && (err != nil || old.From != Typed) {
		if err := opens(pass); err != nil {
			return s, err
		}
	}
	switch s.From {
	case Typed:
	case Keychain, FIDO2:
		if s.From == FIDO2 && old.From == FIDO2 && old.Spare.Ref != "" {
			if err := fidoNot(old.Spare, "this is the spare, which stays: plug in another security key"); err != nil {
				return s, err
			}
		}
		if s, err = Keep(s, pass); err != nil {
			return s, err
		}
		if s.From == FIDO2 && old.From == FIDO2 {
			s.Spare = old.Spare
		}
	default:
		p, err := read(s)
		if err != nil {
			return s, err
		}
		defer clear(p)
		if err := opens(p); err != nil {
			return s, err
		}
	}
	return s, Save(dir, s)
}

// waitFor runs f, which waits when the desktop asks its user to unlock the
// keychain: a while with somebody at the terminal, briefly without.
func waitFor(terminal bool, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	limit := unlockAlone
	if terminal {
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			fmt.Fprintln(os.Stderr, "Waiting for the system keychain: this machine's screen may ask you to unlock it (ctrl-c stops).")
		}
		limit = 2 * time.Minute
	}
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		return errors.New("it is locked, and nobody unlocked it")
	}
}

var unlockAlone = 10 * time.Second

// Usable says why a place cannot be used on this machine, "" if it can.
func Usable(from string) string {
	switch from {
	case BW, BWS, OnePass:
		if _, err := exec.LookPath(from); err != nil {
			return from + " is not installed"
		}
	case FIDO2:
		for _, t := range []string{"fido2-token", "fido2-cred", "fido2-assert"} {
			if _, err := exec.LookPath(t); err != nil {
				return "needs libfido2's tools: apt install fido2-tools, or brew install libfido2"
			}
		}
	case Keychain:
		if !hasKeychain() {
			return "this machine has none"
		}
	}
	return ""
}
