package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/term"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/passsource"
	"github.com/hanlinai/trajrl-cli/internal/tui"
)

func readSource(s passsource.Source) ([]byte, error) {
	return s.Read(term.IsTerminal(int(os.Stdin.Fd())), ownerkey.RunPassphraseCmd)
}

func passphraseSetting(dir string, terminal bool) ([]byte, bool, error) {
	s, set, err := passsource.Load(dir)
	if err != nil {
		return nil, set, err
	}
	if s.From == passsource.Typed {
		if terminal && !set {
			fmt.Fprintf(os.Stderr, "Tired of typing it? %s key passphrase takes it from Bitwarden, 1Password, the system keychain or another tool.\n", prog)
		}
		return nil, false, nil
	}
	p, err := s.Read(terminal, ownerkey.RunPassphraseCmd)
	return p, true, err
}

var passphrasePlaces = []struct{ from, name, note, ask string }{
	{passsource.Typed, "Type it each time", "the default", ""},
	{passsource.BW, "Bitwarden", "for you: bw asks for the master password when the vault is locked", "Name or ID of the item in Bitwarden: "},
	{passsource.BWS, "Bitwarden Secrets Manager", "for an agent: a machine account that reads one secret", "ID of the secret: "},
	{passsource.OnePass, "1Password", "", "Secret reference (op://VAULT/ITEM/password): "},
	{passsource.Keychain, "System keychain", "typed once more, then kept by this machine", ""},
	{passsource.FIDO2, "Security key (YubiKey), on trial", "typed once more, then a touch opens it", ""},
	{passsource.Command, "Another tool", "your own command that prints it", "Command: "},
}

func newKeyPassphrase(dir string) (pass []byte, keep, done func() error, err error) {
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, nil, nil, err
	}
	places := []struct{ from, name, note string }{
		{passsource.Typed, "I type it each time", "you make up at least 20 characters"},
		{passsource.BW, "Bitwarden", "made for you; bw asks for your master password when the vault is locked"},
		{passsource.Keychain, "System keychain", "made for you; nothing to type on this machine"},
		{passsource.FIDO2, "Security key (YubiKey), on trial", "made for you; a touch opens it; add a spare: " + prog + " key passphrase fido2 -spare"},
	}
	rows := make([]tui.Choice, len(places))
	free := false
	for i, p := range places {
		why := passsource.Usable(p.from)
		if why != "" {
			p.note = why
		}
		free = free || i > 0 && why == ""
		rows[i] = tui.Choice{Free: why == "", Picked: p.name, Cells: []string{p.name, p.note}}
	}
	if !free {
		return nil, nil, nil, nil
	}
	fmt.Fprintln(os.Stderr, "Your disk key is a file on this machine, sealed with a passphrase.")
	for {
		i, err := tui.Pick("Passphrase", "Who keeps the passphrase?", []string{"PLACE", ""}, rows)
		if err != nil {
			return nil, nil, nil, err
		}
		if i < 0 {
			fmt.Fprintln(os.Stderr, "Cancelled; no key was made.")
			os.Exit(130)
		}
		if i == 0 {
			return nil, nil, func() error { return passsource.Save(dir, passsource.Source{From: passsource.Typed}) }, nil
		}
		s, err := passsource.Ready(places[i].from, dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
			continue
		}
		pass := []byte(rand.Text() + rand.Text())
		where := places[i].name
		keep := func() (err error) {
			if s.From == passsource.BW {
				where += ", item \"" + s.Ref + "\""
			}
			s, err = passsource.Keep(s, pass)
			return err
		}
		return pass, keep, func() error {
			if err := passsource.Save(dir, s); err != nil {
				return fmt.Errorf("the key file is written and its passphrase is in %s, but the setting was not saved: %w; next: %s key passphrase", where, err, prog)
			}
			if s.From == passsource.FIDO2 {
				fmt.Printf("\nYour security key opens it: %s asks for a touch.\n", prog)
				return nil
			}
			fmt.Printf("\nIts passphrase is in %s: %s takes it from there.\n", where, prog)
			return nil
		}, nil
	}
}

func pickPassphrasePlace() (s passsource.Source, ok bool, err error) {
	rows := make([]tui.Choice, len(passphrasePlaces))
	for i, p := range passphrasePlaces {
		note, why := p.note, passsource.Usable(p.from)
		if why != "" {
			note = why
		}
		rows[i] = tui.Choice{Free: why == "", Picked: p.name, Cells: []string{p.name, note}}
	}
	i, err := tui.Pick("Passphrase", "Where does the owner key's passphrase come from?", []string{"PLACE", ""}, rows)
	if err != nil || i < 0 {
		return s, false, err
	}
	s.From = passphrasePlaces[i].from
	if q := passphrasePlaces[i].ask; q != "" {
		s.Ref = askLine(q)
	}
	return s, true, nil
}

// keyPassphraseCmd is "key passphrase [PLACE [WHICH]]": args[0] is "passphrase".
func keyPassphraseCmd(args []string) int {
	const usage = "usage: %s key passphrase [bw ITEM | bws SECRET-ID | op REFERENCE | keychain | fido2 [-spare] [-with-pin] | command 'COMMAND' | typed] [-dir DIR] [--json]"
	fs := flag.NewFlagSet(prog+" key passphrase", flag.ContinueOnError)
	dir := fs.String("dir", keycmd.DefaultDir(), "where the key file is")
	passFile := fs.String("passphrase-file", "", "(keychain, fido2) a file only you can read holding the passphrase to put there")
	fs.StringVar(&ownerkey.PassphraseCmd, "passphrase-cmd", "", "(keychain, fido2) a command that prints the passphrase to put there")
	spare := fs.Bool("spare", false, "(fido2) set up a second security key: either one opens the owner key")
	pin := fs.Bool("with-pin", false, "(fido2) ask for the security key's PIN too, not only a touch")
	asJSON := fs.Bool("json", false, "print the setting as one JSON object")
	pos, _, err := parseAround(fs, args[1:])
	if err != nil {
		return flagError(err)
	}
	if len(pos) > 2 {
		return fail(clierr.Usage, usage, prog)
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	now, _, err := passsource.Load(abs)
	show := func(s passsource.Source) int {
		if *asJSON {
			json.NewEncoder(os.Stdout).Encode(struct {
				Dir string `json:"dir"`
				passsource.Source
			}{abs, passsource.Source{From: s.From, Ref: s.Ref}})
		} else {
			fmt.Printf("Passphrase of %s: %s\n", ownerkey.KeyFileIn(abs), s)
		}
		return 0
	}
	terminal := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
	var s passsource.Source
	switch {
	case len(pos) > 0:
		s.From = pos[0]
		if len(pos) == 2 {
			s.Ref = pos[1]
		}
	case *asJSON || !terminal:
		if err != nil {
			return fail(clierr.Failed, "%v", err)
		}
		return show(now)
	}
	if (*spare || *pin) && s.From != passsource.FIDO2 {
		return fail(clierr.Usage, "-spare and -with-pin go with fido2")
	}
	key := ownerkey.KeyFileIn(abs)
	if err := ownerkey.KeyFileShape(key); err != nil {
		return failNext(clierr.Failed, prog+" key init", "there is no key file to choose for: %v", err)
	}
	if s.From == "" {
		if err == nil {
			fmt.Fprintf(os.Stderr, "%s\nNow: %s\n", key, now)
		}
		var ok bool
		if s, ok, err = pickPassphrasePlace(); err != nil {
			return fail(clierr.Failed, "%v", err)
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "Cancelled; nothing was changed.")
			return 130
		}
	}
	opens := func(p []byte) error {
		m, err := ownerkey.LoadKeyFile(key, p)
		if err != nil {
			if errors.Is(err, ownerkey.ErrKeyFileAuth) {
				return fmt.Errorf("that passphrase does not open %s", key)
			}
			return err
		}
		m.Wipe()
		return nil
	}
	if *spare {
		if s.Ref != "" {
			return fail(clierr.Usage, usage, prog)
		}
		return spareKey(abs, key, now, err, *pin, *passFile, terminal, opens, show)
	}
	keeps := s.From == passsource.Keychain || s.From == passsource.FIDO2
	if keeps && s.Ref != "" {
		return fail(clierr.Usage, usage, prog)
	}
	var pass []byte
	switch old := now.From != passsource.Typed || err != nil; {
	case keeps:
		if s.From == passsource.Keychain {
			s.Ref = abs
		}
		_, given, _ := ownerkey.GivenPassphrase(*passFile)
		swap := s.From == passsource.FIDO2 && now.From == passsource.FIDO2 && !given
		if swap && !terminal {
			return fail(clierr.NeedsOwner, "changing to another security key needs the old one, then the new one: run it on a terminal, or give -passphrase-file")
		}
		if s.From == passsource.FIDO2 && !swap {
			if s, err = passsource.Ready(s.From, abs); err != nil {
				return fail(clierr.Failed, "%v; the setting is as it was", err)
			}
		}
		if swap {
			fmt.Fprintln(os.Stderr, "First the security key that opens it now.")
		}
		if pass, err = ownerkey.Passphrase(abs, *passFile, "Passphrase of "+key+": "); err == nil && swap {
			askLine("Now leave only the new security key plugged in, and press Enter: ")
		}
	case s.From == passsource.Typed && old:
		var given bool
		if pass, given, err = ownerkey.GivenPassphrase(*passFile); !given {
			fmt.Fprintf(os.Stderr, "So far it came from: %s. Type it once, to show that you have it.\n", now)
			if pass, err = ownerkey.AskSecret("Passphrase of " + key + ": "); err != nil {
				err = fmt.Errorf("typed needs the passphrase once, as you may never have seen it: %w", err)
			}
		}
	default:
		err = nil
	}
	if err != nil {
		return failErr(clierr.Failed, err)
	}
	defer clear(pass)
	if err := s.Check(); err != nil && s.From != passsource.FIDO2 {
		return fail(clierr.Usage, "%v", err)
	}
	s.PIN = *pin
	s, err = passsource.Set(abs, s, pass, readSource, opens)
	if err != nil {
		return fail(clierr.Failed, "%v; the setting is as it was", err)
	}
	return show(s)
}

func spareKey(dir, key string, now passsource.Source, bad error, pin bool, passFile string, terminal bool, opens func([]byte) error, show func(passsource.Source) int) int {
	if bad != nil {
		return fail(clierr.Failed, "%v", bad)
	}
	if now.From != passsource.FIDO2 {
		return failNext(clierr.Usage, prog+" key passphrase fido2", "a spare is for a security key: set up the first one")
	}
	_, given, _ := ownerkey.GivenPassphrase(passFile)
	if !given && !terminal {
		return fail(clierr.NeedsOwner, "a spare needs the security key of now, then the spare: run it on a terminal, or give -passphrase-file")
	}
	if !given {
		fmt.Fprintln(os.Stderr, "First the security key that opens it now.")
	}
	pass, err := ownerkey.Passphrase(dir, passFile, "Passphrase of "+key+": ")
	if err != nil {
		return failErr(clierr.Failed, err)
	}
	defer clear(pass)
	if !given {
		askLine("Now leave only the spare security key plugged in, and press Enter: ")
	}
	s, err := passsource.SetSpare(dir, pin, pass, opens)
	if err != nil {
		return fail(clierr.Failed, "%v; the setting is as it was", err)
	}
	return show(s)
}
