// Package keycmd is sbxkey, the sandbox owner's key tool (cmd/sbxkey runs
// it as it is), and the commands of trajrl that need the owner's key
// (MainWith, #123).
//
// sbxkey is the sandbox owner's key tool. The owner, not the platform, holds
// every disk key of their sandboxes: one master secret, in a key file sealed
// under a passphrase on the owner's machine and on paper as a recovery
// phrase. At every boot a sandbox's TD waits; sbxkey, run by the owner, is
// handed the TD's connection by the platform, checks the TD's quote (Intel's
// signature chain, every TCB level UpToDate, the owner's launch policy, this
// sandbox, this session) and only then sends the disk secret. See
// internal/ownerkey.
//
//	sbxkey init                      make the master secret; shows the recovery phrase once
//	sbxkey restore                   rebuild the key file from the recovery phrase
//	sbxkey backup-check              check your written recovery phrase against the key file
//	sbxkey start  [flags] NAME       unlock NAME's boot (the platform starts it if stopped)
//	sbxkey unlock [flags] NAME       the same
//	sbxkey new    [flags] NAME [entry flags...]
//	                                 create NAME at the platform, then unlock its first boot
//	                                 (-prompt TEXT: with a coding agent started on a task, prompt.go)
//	sbxkey rename OLD NEW            follow a rename at the platform (ssh ENTRY rename OLD NEW)
//	sbxkey known-hosts [NAME]        write your sandboxes' SSH host keys for your ssh (sshpin.go)
//	sbxkey keys add|remove|list|sync change the keys your sandboxes accept, signed by you (keys.go)
//	sbxkey recovery-key init         a key that may only sign those changes, kept offline
//
// There is no flag that relaxes or skips any check of the quote, and no
// unattested mode. The one exception is not in this program as built and
// shipped: a binary built with the Go build tag "rehearsal" (rehearsal.go)
// has -dev-insecure-rehearsal, for the emulated rehearsal only, where the
// guests are not TDs. A normal build has neither the flag nor the code
// behind it (TestBuildTagDefaultHasNoRehearsal).
package keycmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/hanlinai/trajrl-cli/internal/attest"
	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/policyset"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/proto"
	"github.com/hanlinai/trajrl-cli/internal/sealedfile"
	"github.com/hanlinai/trajrl-cli/internal/userverify"
)

const usage = `usage:
  sbxkey init         [-dir DIR] [-passphrase-file FILE]
  sbxkey restore      [-dir DIR] [-passphrase-file FILE] [-from FILE]
  sbxkey backup-check [-dir DIR] [-passphrase-file FILE]
  sbxkey start        [flags] NAME
  sbxkey unlock       [flags] NAME
  sbxkey new          [flags] NAME [flags for the entry point's new command...]
  sbxkey rename       [-dir DIR] OLD NEW   after "rename OLD NEW" at the platform: your record follows
  sbxkey known-hosts  [-dir DIR] [-domain D] [-ssh-known-hosts PATH] [-entry HOST:PORT -entry-key KEY [-i KEYFILE]] [NAME]
                                           write the SSH host keys on your record where your ssh reads them,
                                           without an unlock (for sandboxes made before sbxkey did this itself)
  sbxkey keys list|add|remove|sync ...     your signed statement of SSH keys, which your sandboxes follow
  sbxkey recovery-key init                 a recovery key, shown once, kept offline ("sbxkey keys" for more)

flags of start, unlock and new:
  -entry HOST:PORT -entry-key 'ssh-ed25519 AAAA...'   the platform's SSH entry point, its key pinned
  -policy FILE (repeatable)                            the launch policies you accept (required)
  -i KEYFILE                                           your SSH key (default: your SSH agent)
  -authorized-keys FILE                                keys for root in a new sandbox (default: the key used for the entry)
  -setup-script FILE                                   run once after the first boot
  -image REGISTRY/REPO@sha256:...                      the sandbox's own image, by digest (new: also --image after NAME);
                                                       its TD pulls and checks it at the first boot, over the base image
  -registry-auth FILE                                  USER:PASSWORD for the image's registry, sent to the TD only
  -env KEY=VALUE (repeatable)                          an environment variable for login shells and services,
                                                       set at the first boot (a prelude to the setup script)
  -accept-older N                                      accept an older disk at exactly boot N (a snapshot you restored)
  -accept-newer N                                      accept a newer disk at exactly boot N (started from another machine of yours)
  -first-boot                                          (start, unlock) accept a first boot: a blank disk is formatted
  -accept-recovered                                    (start, unlock) unlock a copy recovered after its host failed
                                                       without asking (the platform's notice is shown first)
  -accept-shape SHAPE                                  (start, unlock) accept NAME at another shape than your record's: its
                                                       boot must be of exactly this one (4c16g: 4 vCPUs, 16 GiB of memory)
  -prompt TEXT | -prompt-file FILE                     (new) start a coding agent on this task at the first boot; its
                                                       key is asked for (not shown), or read as one line from a pipe
  -agent claude|codex|pi -agent-provider P -no-agent-key
                                                       (new, with -prompt) the agent (default claude), pi's provider
                                                       (default anthropic), or no key (add one later)
  -known-host NAME (repeatable)                        host names to pin the SSH host key for (default: NAME
                                                       and NAME.DOMAIN)
  -domain D                                            (also rename) the platform's domain for sandbox names
                                                       (default: asked of the entry point, and remembered)
  -ssh-known-hosts PATH | none                         (also rename) the file your ssh reads your sandboxes' host
                                                       keys from, written after every unlock (default:
                                                       ~/.ssh/sbx_known_hosts, for sbxkey's own directory); none: no file
  -dir DIR -passphrase-file FILE
`

// rehearsalUsage and rehearsalFlags are set only in a binary built with the
// tag "rehearsal" (rehearsal.go). rehearsalFlags adds its flags to a boot
// command's flag set and returns what to do once they are parsed.
var (
	rehearsalUsage string
	rehearsalFlags func(fs *flag.FlagSet) (parsed func())
)

// die ends the command on err: exit status 1, or under trajrl the status
// clierr gives err (3: the owner is needed, 255: the entry point was not
// reached), with --json the error as one JSON object on stderr.
func die(err error) {
	code := clierr.Code(err, clierr.Failed)
	if ownerkey.Tool == "sbxkey" {
		code = clierr.Failed
	}
	next := ""
	var n *nextErr
	if errors.As(err, &n) {
		next = n.next
	} else if strings.Contains(err.Error(), "billing topup AMOUNT") {
		next = ownerkey.Command("billing topup AMOUNT")
	}
	clierr.WriteNext(os.Stderr, ownerkey.Tool, asJSON, code, err.Error(), next)
	os.Exit(code)
}

type nextErr struct {
	error
	next string
}

const (
	newRetries    = 3
	newRetryPause = time.Second
)

var sandboxLimitRe = regexp.MustCompile(`sandbox limit reached: (\d+) of (\d+)\s*$`)

// usageExit ends the command on a wrong command line: text, the usage, on
// stderr, or with --json {"error": "usage: ...", "code": 2}.
func usageExit(text string) {
	if asJSON {
		clierr.Write(os.Stderr, ownerkey.Tool, true, clierr.Usage, text)
	} else {
		fmt.Fprint(os.Stderr, text)
	}
	os.Exit(clierr.Usage)
}

// asJSON: --json was given to new, start or unlock (trajrl only): the
// result is one JSON object on jsonOut (the real stdout), everything for
// people goes to stderr, and an error is {"error": ..., "code": N}.
var (
	asJSON  bool
	jsonOut = os.Stdout
)

// Options is what trajrl gives sbxkey's commands (#123). The zero value is
// sbxkey as it is; the commands it prints name ownerkey.Tool.
type Options struct {
	// Entry, EntryKey, Identity, Domain and Policies are the values of
	// -entry, -entry-key, -i, -domain and -policy (each one) for a command
	// that has the flag and was not given it. They are set on the parsed
	// flags, never added to the command line: a command without -entry is
	// never given one.
	Entry, EntryKey, Identity, Domain string
	Policies                          []string
	// NoPolicy, if set, is the error of start, unlock and new without any
	// policy (one that says how to add one).
	NoPolicy string
	// ArgsAfterName lets start and unlock take their flags after NAME too.
	ArgsAfterName bool
	Ready         func(given map[string]bool, dir string) []string
	// JSON: --json is among the arguments (trajrl's new, start, unlock).
	JSON            bool
	Restart         bool
	NoSSHConfig     bool
	NotConfidential func(name string) bool
	Up              func(name string)
	// SetupDone waits for the setup script of a new sandbox and returns why it failed.
	SetupDone func(name string) error
}

// options are this run's.
var options Options

// given is the flags the person gave (before the defaults of options).
var given = map[string]bool{}

// applyDefaults sets the flags of fs that the command has and the person
// did not give to the values of options; skip names flags that keep their
// own default. It records what was given.
func applyDefaults(fs *flag.FlagSet, skip ...string) {
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	set := func(name string, values ...string) {
		if given[name] || fs.Lookup(name) == nil || slices.Contains(skip, name) {
			return
		}
		for _, v := range values {
			if v != "" {
				if err := fs.Set(name, v); err != nil {
					die(fmt.Errorf("-%s %s: %w", name, v, err))
				}
			}
		}
	}
	set("entry", options.Entry)
	set("entry-key", options.EntryKey)
	set("i", options.Identity)
	set("domain", options.Domain)
	set("policy", options.Policies...)
}

// renderUsage is a usage text with its commands under ownerkey.Tool.
func renderUsage(s string) string {
	if ownerkey.Tool == "sbxkey" {
		return s
	}
	old := "sbxkey"
	var pairs []string
	for _, c := range []string{"init", "restore", "backup-check"} {
		pairs = append(pairs, old+" "+c, ownerkey.Command(c))
	}
	pairs = append(pairs, "  -dir DIR -passphrase-file FILE\n", `  -dir DIR -passphrase-file FILE
  -passphrase-cmd COMMAND                              a command that prints the passphrase, such as your
                                                       password manager's ($`+ownerkey.PassphraseCmdEnv+`: the same)
`)
	pairs = append(pairs, "the launch policies you accept (required)", "the launch policies you accept (default: those of "+ownerkey.Tool+" policy list)")
	return strings.NewReplacer(append(pairs, old+" ", ownerkey.Tool+" ")...).Replace(s)
}

const bootFlagsTitle = "flags of start, unlock and new:\n"

func BootFlags() string {
	_, flags, _ := strings.Cut(renderUsage(usage+rehearsalUsage), bootFlagsTitle)
	return bootFlagsTitle + flags
}

type paths []string

func (p *paths) String() string     { return strings.Join(*p, ",") }
func (p *paths) Set(v string) error { *p = append(*p, v); return nil }

type opts struct {
	keep, kept                        func() error
	dir, passFile, from               string
	entry, entryKey, keyFile          string
	policies, knownHosts, env         paths
	authorizedKeys, setupScript       string
	image, registryAuth               string
	acceptOlder, acceptNewer          uint64
	firstBoot, acceptRecovered        bool
	acceptShape                       string
	prompt                            promptOpts
	wait                              time.Duration
	keyPath, statePath, knownHostPath string
	pin                               sshPin
	// json: -json was given (trajrl's new, start, unlock).
	json bool
	// saveRefused: -save-refused-quote, trajrl's new, start, unlock.
	saveRefused string
	cmd         string
}

// DefaultDir is sbxkey's own directory: $SBXKEY_DIR, or sbxkey in the
// user's configuration directory.
func DefaultDir() string { return defaultDir() }

func defaultDir() string {
	if d := os.Getenv("SBXKEY_DIR"); d != "" {
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "sbxkey")
	}
	return ".sbxkey"
}

// Main is sbxkey, its command line os.Args.
func Main() { MainWith(os.Args[1:], Options{}) }

// MainWith runs sbxkey's command args (without the program's name) with
// opt. Like sbxkey it exits on an error.
func MainWith(args []string, opt Options) {
	options = opt
	usage := renderUsage(usage + rehearsalUsage)
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd := args[0]
	boot := cmd == "start" || cmd == "unlock" || cmd == "new"
	// --json is trajrl's, for new, start and unlock (sbxkey has none).
	jsonFlag := boot && ownerkey.Tool != "sbxkey"
	if jsonFlag && opt.JSON {
		asJSON = true
		// Whatever is printed for people goes to stderr; stdout carries
		// the one object.
		jsonOut, os.Stdout = os.Stdout, os.Stderr
		defer func() { os.Stdout = jsonOut }()
	}
	if cmd == "keys" || cmd == "recovery-key" { // keys.go (#65)
		if err := keysMain(args); err != nil {
			die(err)
		}
		return
	}
	o := opts{cmd: cmd}
	fs := flag.NewFlagSet(ownerkey.Command(cmd), flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	if asJSON {
		// A wrong flag is said as JSON too (parseFailed), and only that.
		fs.Init(ownerkey.Command(cmd), flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Usage = func() {}
	}
	parsed := defineFlags(fs, &o, cmd, boot, jsonFlag)
	var pos []string
	if opt.ArgsAfterName && (cmd == "start" || cmd == "unlock") {
		var err error
		pos, err = parseInterleaved(fs, args[1:]) // exits on an error, but with --json
		parseFailed(err)
	} else {
		parseFailed(fs.Parse(args[1:]))
		pos = fs.Args()
	}
	applyDefaults(fs)
	if parsed != nil {
		parsed()
	}
	if err := o.pin.resolve(o.dir); err != nil {
		die(err)
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "prompt":
			o.prompt.textSet = true
		case "agent", "agent-provider", "no-agent-key":
			o.prompt.agentSet = true
		}
	})
	o.keyPath = filepath.Join(o.dir, "owner.key")
	o.statePath = filepath.Join(o.dir, "sandboxes.json")
	o.knownHostPath = filepath.Join(o.dir, "known_hosts")
	var err error
	switch cmd {
	case "init":
		err = initKey(&o)
	case "restore":
		err = restore(&o)
	case "backup-check":
		err = backupCheck(&o)
	case "start", "unlock", "new":
		if len(pos) < 1 || (cmd != "new" && len(pos) != 1) {
			usageExit(usage)
		}
		err = unlock(&o, cmd == "new", pos[0], pos[1:])
	case "rename":
		if len(pos) != 2 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		err = rename(&o, pos[0], pos[1])
	case "known-hosts":
		err = knownHosts(&o, pos)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		die(err)
	}
}

func withoutOwnUnlock(out, name string) string {
	if i := strings.Index(out, name+" waits for its owner's key, which this service never holds."); i >= 0 {
		out = strings.TrimRight(out[:i], "\n")
	}
	return strings.Replace(out, "; run on your own machine: trajrl unlock "+name+" -first-boot)", ")", 1)
}

func defineFlags(fs *flag.FlagSet, o *opts, cmd string, boot, jsonFlag bool) (parsed func()) {
	fs.StringVar(&o.dir, "dir", defaultDir(), "where the key file, the state and known_hosts are")
	fs.StringVar(&o.passFile, "passphrase-file", "", "a file only you can read holding the key file's passphrase (default: asked on the terminal)")
	if ownerkey.Tool != "sbxkey" {
		fs.StringVar(&ownerkey.PassphraseCmd, "passphrase-cmd", "", "a command that prints the key file's passphrase, such as your password manager's (run by your shell; what it prints is not shown)")
	}
	if cmd == "restore" {
		fs.StringVar(&o.from, "from", "", "the disk key file the website gave you (JSON with recovery_phrase), or a file holding the phrase (default: asked on the terminal)")
	}
	if jsonFlag {
		fs.BoolVar(&o.json, "json", false, "print the result as one JSON object on stdout (the account for people goes to stderr)")
		fs.StringVar(&o.saveRefused, "save-refused-quote", "", "write the raw quote of a refused unlock to FILE (for a review of the refusal)")
	}
	if boot {
		fs.StringVar(&o.entry, "entry", "", "the platform's SSH entry point, host:port")
		fs.StringVar(&o.entryKey, "entry-key", "", "the entry point's SSH host key as the platform publishes it")
		fs.StringVar(&o.keyFile, "i", "", "your SSH private key file (default: your SSH agent)")
		fs.Var(&o.policies, "policy", "a launch policy you accept (JSON); several may be given, one must match in full")
		fs.StringVar(&o.authorizedKeys, "authorized-keys", "", "authorized_keys for root at the first boot (default: the key used for the entry point)")
		fs.StringVar(&o.setupScript, "setup-script", "", "a script run once after the first boot (- reads it from standard input)")
		fs.StringVar(&o.image, "image", "", "the sandbox's own image, REGISTRY/REPO@sha256:... (by digest; pulled and checked by the TD at its first boot)")
		fs.StringVar(&o.registryAuth, "registry-auth", "", "a file holding USER:PASSWORD for the image's registry (sent to the TD with the first boot only)")
		fs.Var(&o.env, "env", "KEY=VALUE, set at the first boot for login shells (/etc/environment) and services (systemd DefaultEnvironment); repeatable")
		fs.Uint64Var(&o.acceptOlder, "accept-older", 0, "accept an older disk at exactly this boot epoch (a snapshot you restored on purpose; a refused start names the number)")
		fs.Uint64Var(&o.acceptNewer, "accept-newer", 0, "accept a newer disk at exactly this boot epoch (started from another machine of yours; a refused start names the number)")
		if cmd != "new" {
			fs.BoolVar(&o.firstBoot, "first-boot", false, "accept a first boot (a blank disk formatted) for a sandbox that has never booted")
			fs.BoolVar(&o.acceptRecovered, "accept-recovered", false, "unlock a copy recovered after its host failed without asking (its notice is shown)")
			fs.StringVar(&o.acceptShape, "accept-shape", "", "accept the sandbox at another shape than your record's: its boot must be of exactly this one (4c16g; a refused start names it)")
		}
		// Taken by start and unlock too, to be refused there by name.
		fs.StringVar(&o.prompt.text, "prompt", "", "(new) a task for a coding agent, started at the first boot")
		fs.StringVar(&o.prompt.file, "prompt-file", "", "(new) the task from a file")
		fs.StringVar(&o.prompt.agent, "agent", "", "(new, with -prompt) claude, codex or pi (default claude)")
		fs.StringVar(&o.prompt.provider, "agent-provider", "", "(new, with -prompt, -agent pi) the provider of pi's key (default anthropic)")
		fs.BoolVar(&o.prompt.noKey, "no-agent-key", false, "(new, with -prompt) put no key in the sandbox; add one later")
		fs.Var(&o.knownHosts, "known-host", "a host name to pin the SSH host key for (default: the sandbox's name)")
		fs.DurationVar(&o.wait, "wait", ownerkey.PreambleWait, "how long to wait for the platform to hand over the TD's connection, and then for the sandbox to take SSH logins")
		if rehearsalFlags != nil {
			parsed = rehearsalFlags(fs)
		}
	}
	sshPinFlags(fs, o, cmd)
	return parsed
}

// NameOfNew is the NAME among new's args (args[0] is "new"), "" if there
// is none, and its place: after trajrl's own flags, where the platform's
// begin.
func NameOfNew(args []string) (string, int) {
	fs := newFlags()
	i := 1
	for i < len(args) {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], i + 1
			}
			return "", i + 1
		}
		if len(a) < 2 || a[0] != '-' {
			return a, i
		}
		name, _, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		f := fs.Lookup(name)
		if f == nil {
			return "", i
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); hasVal || ok && b.IsBoolFlag() {
			i++
		} else {
			i += 2
		}
	}
	return "", min(i, len(args))
}

func newFlags() *flag.FlagSet {
	var o opts
	fs := flag.NewFlagSet("new", flag.ContinueOnError)
	defineFlags(fs, &o, "new", true, true)
	return fs
}

func NameAfterFlags(args []string) string {
	name, at := NameOfNew(args)
	if name != "" {
		return ""
	}
	fs := newFlags()
	for i := at; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if len(a) < 2 || a[0] != '-' {
			return a
		}
		f, _, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if hasVal || entryFlags[f] {
			continue
		}
		if fl := fs.Lookup(f); fl != nil {
			if b, ok := fl.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				continue
			}
		}
		i++
	}
	return ""
}

// parseFailed ends the command on a flag the flag set refused: only with
// --json does the flag set return the error (ContinueOnError) rather than
// exit, and it is said as JSON, with exit status 2.
func parseFailed(err error) {
	if err == nil {
		return
	}
	if errors.Is(err, flag.ErrHelp) {
		usageExit(renderUsage(usage + rehearsalUsage))
	}
	die(clierr.With(clierr.Usage, err))
}

// --- passphrases and the terminal -------------------------------------------

var stdin = bufio.NewReader(os.Stdin)

func isTerminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func readLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	s, err := stdin.ReadString('\n')
	if err != nil && (err != io.EOF || s == "") {
		return "", errors.New("no answer")
	}
	return strings.TrimSpace(s), nil
}

func askSecret(prompt string) ([]byte, error) { return ownerkey.AskSecret(prompt) }

func passphrase(o *opts, isNew bool) ([]byte, error) {
	var p []byte
	var given bool
	var err error
	if isNew && (o.passFile != "" || ownerkey.Tool != "sbxkey") {
		p, given, err = ownerkey.GivenPassphrase(o.passFile)
	}
	switch {
	case given:
	case !isNew:
		// -passphrase-file, $TRAJRL_PASSPHRASE_FILE, the terminal; never a
		// wait on a stdin that is not one (ErrNeedsPassphrase).
		p, err = ownerkey.Passphrase(o.dir, o.passFile, "Passphrase of "+o.keyPath+": ")
	default:
		if ownerkey.NewKey != nil && isTerminal() {
			if p, o.keep, o.kept, err = ownerkey.NewKey(o.dir); err != nil || p != nil {
				break
			}
		}
		if p, err = askSecret(fmt.Sprintf("New passphrase for the key file (at least %d characters): ", ownerkey.MinPassphrase)); err != nil {
			return nil, err
		}
		again, err := askSecret("The same passphrase again: ")
		if err != nil {
			return nil, err
		}
		if string(again) != string(p) {
			return nil, errors.New("the two passphrases differ")
		}
	}
	if err != nil {
		return nil, err
	}
	if isNew && len(p) < ownerkey.MinPassphrase {
		return nil, fmt.Errorf("the passphrase has %d characters; at least %d are required", len(p), ownerkey.MinPassphrase)
	}
	return p, nil
}

func writeKey(o *opts, m *ownerkey.Master, pass []byte) error {
	if _, err := os.Lstat(o.keyPath); err == nil {
		return fmt.Errorf("%s exists; a key file is never written over", o.keyPath)
	}
	if o.keep != nil {
		if err := o.keep(); err != nil {
			return fmt.Errorf("%w; no key file was written", err)
		}
	}
	if err := m.WriteKeyFile(o.keyPath, pass); err != nil {
		return err
	}
	if o.kept != nil {
		return o.kept()
	}
	if ownerkey.Forget != nil {
		return ownerkey.Forget(o.dir)
	}
	return nil
}

func loadMaster(o *opts) (*ownerkey.Master, error) {
	pass, err := passphrase(o, false)
	if err != nil {
		return nil, err
	}
	return ownerkey.Open(o.keyPath, pass)
}

func randIndex(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

// --- init, restore, backup-check -------------------------------------------

func initKey(o *opts) error {
	if _, err := os.Stat(o.keyPath); err == nil {
		return fmt.Errorf("%s exists; a key file is never written over (to start from your recovery phrase: %s into another -dir)", o.keyPath, ownerkey.Command("restore"))
	}
	// The phrase is shown on a terminal only, never into a file or a pipe.
	if !term.IsTerminal(int(os.Stdout.Fd())) || !isTerminal() {
		return errors.New("init shows your recovery phrase once and asks you to type part of it back: run it on a terminal")
	}
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return err
	}
	pass, err := passphrase(o, true)
	if err != nil {
		return err
	}
	m, err := ownerkey.NewMaster()
	if err != nil {
		return err
	}
	defer m.Wipe()
	groups := ownerkey.PhraseGroupsOf(m.Phrase())
	fmt.Printf(`
YOUR RECOVERY PHRASE. Write it down, on paper, now.

Every disk of every sandbox of yours is locked by the secret below. Nobody
else has it: not the platform, not its operator. If you lose both this phrase
and your key file (or its passphrase), every sandbox's data is gone for good.

    %s
    %s

It is shown once. (Letters I, L read as 1, O as 0; case does not matter.)
`, strings.Join(groups[:7], "-"), strings.Join(groups[7:], "-"))
	for attempt := 0; ; attempt++ {
		if attempt == 3 {
			return errors.New("the groups typed back do not match; nothing was written. Run " + ownerkey.Command("init") + " again (it makes a new secret)")
		}
		picks := map[int]bool{}
		for len(picks) < 3 {
			picks[randIndex(len(groups))] = true
		}
		ok := true
		for i := range len(groups) {
			if !picks[i] {
				continue
			}
			a, err := readLine(fmt.Sprintf("Type group %d of your phrase (4 characters): ", i+1))
			if err != nil {
				return err
			}
			if ownerkey.NormaliseGroup(a) != groups[i] {
				ok = false
			}
		}
		if ok {
			break
		}
		fmt.Fprintln(os.Stderr, "That does not match what was shown. Check what you wrote down.")
	}
	if err := writeKey(o, m, pass); err != nil {
		return err
	}
	fmt.Printf("\nKey file written: %s (sealed under your passphrase, mode 0600).\n"+
		"Keep a copy of it too. Check your written phrase any time with: %s\n", o.keyPath, ownerkey.Command("backup-check"))
	if ownerkey.Setting != nil && o.keep == nil {
		fmt.Println("To take its passphrase from Bitwarden, 1Password, the system keychain or another tool instead of typing it: " + ownerkey.Command("passphrase"))
	}
	return nil
}

func askPhrase() (*ownerkey.Master, error) {
	s, err := readLine("Your recovery phrase (14 groups of 4): ")
	if err != nil {
		return nil, err
	}
	return ownerkey.ParsePhrase(s)
}

func phraseFrom(path string) (*ownerkey.Master, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer sealedfile.Wipe(b)
	phrase := strings.TrimSpace(string(b))
	if strings.HasPrefix(phrase, "{") {
		var doc struct {
			Phrase string `json:"recovery_phrase"`
		}
		if err := json.Unmarshal(b, &doc); err != nil || doc.Phrase == "" {
			return nil, fmt.Errorf("%s: not a disk key file (no recovery_phrase in it)", path)
		}
		phrase = doc.Phrase
	}
	m, err := ownerkey.ParsePhrase(phrase)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

func restore(o *opts) error {
	if _, err := os.Stat(o.keyPath); err == nil {
		return fmt.Errorf("%s exists; a key file is never written over", o.keyPath)
	}
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return err
	}
	var m *ownerkey.Master
	var err error
	if o.from != "" {
		m, err = phraseFrom(o.from)
	} else {
		m, err = askPhrase()
	}
	if err != nil {
		return err
	}
	defer m.Wipe()
	pass, err := passphrase(o, true)
	if err != nil {
		return err
	}
	if err := writeKey(o, m, pass); err != nil {
		return err
	}
	fmt.Printf("Key file rebuilt: %s. The records of your sandboxes are not in the phrase: the next start of each\n"+
		"accepts its disk as it is (trust on first use) and knows no SSH host key for it.\n", o.keyPath)
	return nil
}

func backupCheck(o *opts) error {
	m, err := loadMaster(o)
	if err != nil {
		return err
	}
	defer m.Wipe()
	written, err := askPhrase()
	if err != nil {
		return fmt.Errorf("%w; check what you wrote down against your key file again", err)
	}
	defer written.Wipe()
	if !written.Equal(m) {
		return errors.New("that is a valid recovery phrase, but not the one of this key file")
	}
	if st, err := ownerkey.OpenState(o.statePath, o.knownHostPath); err == nil {
		st.MarkBackupChecked()
	}
	fmt.Println("Your written recovery phrase restores this key file.")
	return nil
}

// --- rename -------------------------------------------------------------------

// rename follows a rename at the platform (#72). The unlock refuses a
// sandbox whose name there is not its record's, so after "rename OLD NEW"
// the record is renamed here too. Only the name changes: the sandbox's ID,
// from which its disk secret is derived, its boot epoch and its pinned SSH
// host key stay. No key is needed: the record is not secret.
func rename(o *opts, old, name string) error {
	for _, n := range []string{old, name} {
		if !ownerkey.ValidName(n) {
			return fmt.Errorf("%q is not a sandbox name", n)
		}
	}
	st, err := ownerkey.OpenState(o.statePath, o.knownHostPath)
	if err != nil {
		return err
	}
	r, err := st.Rename(old, name)
	if err != nil {
		return err
	}
	fmt.Printf("%s (%s) is %s in your record now. Its boot epoch (%d), its key and its pinned SSH host key are unchanged.\n", old, r.ID, name, r.Epoch)
	if r.SSHHostKey == "" {
		return nil
	}
	domain := sandboxDomain(o, st, nil)
	line, err := st.PinSandbox(old, name, domain, r.SSHHostKey)
	if err != nil {
		return fmt.Errorf("the record is renamed; its SSH host key could not be pinned for %s: %w", name, err)
	}
	fmt.Printf("  SSH host key pinned for %s in %s (the line for %s is gone):\n    %s\n  Lines you pinned with -known-host for other names are as they were.\n", name, o.knownHostPath, old, line)
	writeSSHMirror(o, st, domain)
	return nil
}

// --- start, unlock, new -------------------------------------------------------

func unlock(o *opts, isNew bool, name string, entryArgs []string) error {
	if !ownerkey.ValidName(name) {
		return fmt.Errorf("%q is not a sandbox name", name)
	}
	if isNew && ownerkey.Tool != "sbxkey" {
		// --json after NAME is trajrl's, never the platform's new.
		entryArgs = slices.DeleteFunc(slices.Clone(entryArgs), clierr.IsJSONFlag)
	}
	if isNew && gpuNew(entryArgs) {
		return newGPU(o, name, entryArgs)
	}
	if !isNew && options.NotConfidential != nil && !given["entry"] && options.NotConfidential(name) {
		return plainBoot(o, o.cmd, name)
	}
	if err := o.prompt.check(isNew, o.setupScript); err != nil {
		return err
	}
	if options.Ready != nil {
		if pols := options.Ready(given, o.dir); !given["policy"] {
			o.policies = pols
		}
	}
	// Checked before -prompt asks for a key.
	if len(o.policies) == 0 {
		if options.NoPolicy != "" {
			return errors.New(options.NoPolicy)
		}
		return errors.New("-policy is required: without the measurements you expect there is nothing to check the TD against")
	}
	if o.entry == "" {
		return errors.New("-entry and -entry-key are required")
	}
	var script string
	if o.prompt.given() {
		// Built in memory, the key read here: it is in no local file (prompt.go).
		s, err := buildPrompt(&o.prompt, stdin, isTerminal(), os.Stderr)
		if err != nil {
			return err
		}
		script = s
	} else if o.setupScript == "-" {
		if isTerminal() {
			return errors.New("-setup-script - reads the script from standard input, which is a terminal here: pipe the script in, or give -setup-script FILE")
		}
		b, err := io.ReadAll(io.LimitReader(stdin, proto.MaxSetupScript+1))
		if err != nil {
			return err
		}
		script = string(b)
	} else if o.setupScript != "" {
		b, err := os.ReadFile(o.setupScript)
		if err != nil {
			return err
		}
		script = string(b)
	}
	// -env pairs become a prelude to the script (env.go); the limit counts both.
	hostname := ""
	if isNew || o.firstBoot {
		hostname = name
	}
	setup, err := setupWithEnv(hostname, o.env, script, proto.MaxSetupScript)
	if err != nil {
		return err
	}
	// --image REF among the entry point's arguments is the sandbox's own
	// image (image.go), never sent to the platform.
	if isNew {
		ref, rest, err := imageFromEntryArgs(entryArgs)
		if err != nil {
			return err
		}
		if ref != "" && o.image != "" {
			return errors.New("-image and --image both given")
		}
		if ref != "" {
			o.image, entryArgs = ref, rest
		}
	}
	registryAuth, err := checkImage(o.image, o.registryAuth)
	if err != nil {
		return err
	}
	var asked Asked
	if isNew {
		if asked, err = askedFromEntryArgs(entryArgs); err != nil {
			return clierr.With(clierr.Usage, err)
		}
	}
	if _, _, ok := proto.ParseShape(o.acceptShape); o.acceptShape != "" && !ok && proto.SizeGPUs(o.acceptShape) == 0 {
		return clierr.With(clierr.Usage, fmt.Errorf("-accept-shape %s: a shape is vCPUs and GiB of memory as 4c16g", o.acceptShape))
	}
	pols, err := policyset.Load(o.policies)
	if err != nil {
		return err
	}
	collateral := attest.NewCollateralCacheIn(filepath.Join(o.dir, "collateral"), nil, 0)
	go collateral.Prefetch(context.Background())
	var authorized string
	if o.authorizedKeys != "" {
		b, err := os.ReadFile(o.authorizedKeys)
		if err != nil {
			return err
		}
		for rest := b; len(strings.TrimSpace(string(rest))) > 0; {
			if _, _, _, rest, err = ssh.ParseAuthorizedKey(rest); err != nil {
				return fmt.Errorf("%s: %w", o.authorizedKeys, err)
			}
		}
		authorized = string(b)
	}
	id, err := userverify.LoadIdentity(o.keyFile)
	if err != nil {
		return err
	}
	// Which agent key logs in is the server's choice; it would become root's
	// key in the new sandbox. With more than one, the owner says which.
	if isNew && authorized == "" && id.AgentKeys() > 1 {
		return fmt.Errorf("your SSH agent holds %d keys, and the platform would choose which of them becomes root's key in %s: give -authorized-keys FILE, or -i KEYFILE", id.AgentKeys(), name)
	}
	st, err := ownerkey.OpenState(o.statePath, o.knownHostPath)
	if err != nil {
		return err
	}
	if r := st.ByName(name); o.firstBoot && script == "" && len(o.env) == 0 && r != nil && r.Provisioned {
		setup = ""
	}
	m, err := loadMaster(o)
	if err != nil {
		return err
	}
	defer m.Wipe()
	if st.BackupChecked().IsZero() {
		fmt.Fprintln(os.Stderr, "note: your recovery phrase has never been checked against this key file ("+ownerkey.Command("backup-check")+"). Without it, a lost key file is lost data.")
	}

	first, err := userverify.DialEntryBy(o.entry, o.entryKey, id.Auth, time.Now().Add(o.wait))
	if err != nil {
		return clierr.With(clierr.Transport, err)
	}
	entry := &entryLink{c: first, dial: func() (*ssh.Client, error) {
		return userverify.DialEntryBy(o.entry, o.entryKey, id.Auth, time.Now().Add(relinkFor))
	}}
	defer entry.Close()
	domain := sandboxDomain(o, st, func() (string, error) { return entry.run("domain") })
	if authorized == "" {
		k := id.Used()
		if k == nil {
			k = id.Public()
		}
		if k == nil {
			return errors.New("could not tell which SSH key logged in to the entry point: give -authorized-keys")
		}
		authorized = string(ssh.MarshalAuthorizedKey(k))
	}
	create := func(avoid []string, say bool) error {
		rid, err := st.RequestID(name, strings.Join(append(slices.DeleteFunc(slices.Clone(entryArgs), func(a string) bool { return a == "--no-wait" || a == "-no-wait" }), o.image), "\x00"))
		if err != nil {
			return err
		}
		rest := entryArgs
		if len(avoid) > 0 {
			rest = append(slices.Clone(entryArgs), "--avoid", strings.Join(avoid, ","))
		}
		args := append([]string{"new", name, "--request-id", rid}, rest...)
		used := entry.client()
		out, err := ownerkey.RunEntry(used, args)
		for try := 1; ; try++ {
			if err != nil && strings.Contains(err.Error(), "flag provided but not defined: -request-id") {
				out, err = entry.run(append([]string{"new", name}, rest...)...)
				break
			}
			if !relinkable(err) || try > newRetries {
				break
			}
			fmt.Fprintf(os.Stderr, "the answer to new %s was lost (%v); asking again for the same sandbox\n", name, err)
			time.Sleep(time.Duration(try) * newRetryPause)
			if !entry.again(used, err) {
				err = clierr.With(clierr.Transport, err)
				break
			}
			used = entry.client()
			out, err = ownerkey.RunEntry(used, args)
		}
		if out = withoutOwnUnlock(out, name); out != "" && say {
			fmt.Fprintln(os.Stderr, out) // filtered: no escape sequences
		}
		if m := sandboxLimitRe.FindStringSubmatch(fmt.Sprint(err)); m != nil {
			rm := ownerkey.Command("rm NAME")
			return &nextErr{fmt.Errorf("sandbox limit reached: %s of %s, stopped ones included: remove one (%s)", m[1], m[2], rm), rm}
		}
		return err
	}
	if isNew {
		if err := create(nil, true); err != nil {
			return err
		}
	}
	if isNew || o.firstBoot {
		fmt.Fprintf(os.Stderr, "root's authorized_keys in %s at its first boot:\n%s", name, ownerkey.Printable(authorized))
		if o.image != "" {
			fmt.Fprintf(os.Stderr, "its image, pulled and checked by its TD at the first boot: %s\n", o.image)
		}
	}
	if options.Restart {
		fmt.Fprintf(os.Stderr, "Stopping %s...\n", name)
		// --to-restart: the platform stops nothing it would then refuse to
		// start for the balance (#377). A platform from before it does not
		// know the flag, and has no such rule: a plain stop there.
		_, err := entry.run("stop", "--to-restart", name)
		if err != nil && strings.Contains(err.Error(), "flag provided but not defined: -to-restart") {
			_, err = entry.run("stop", name)
		}
		if err != nil {
			return err
		}
	}
	// seen: the view takesLogins read just now, for the first unlock's
	// own look at the sandbox (openUnlock, bootShape) instead of asking again.
	var seen *sandboxView
	if !isNew && !options.Restart {
		v, hostKey, read := takesLogins(entry, st, name)
		seen = read
		if v != nil {
			fmt.Printf("%s is running already and takes SSH logins: nothing to unlock, nothing was sent.\n", name)
			if options.Up != nil {
				options.Up(name)
			}
			if asJSON {
				writeBootJSON(jsonOut, bootResultOf(name, &v.State, &ownerkey.Outcome{}, hostKey))
			}
			return nil
		}
	}
	// A recovered copy's notice is read and confirmed first (recovered.go).
	rc := recoveredCheck{accept: o.acceptRecovered, tty: isTerminal(), ask: readLine, errw: os.Stderr}
	fetch := func() <-chan *beforeKey { return fetchBeforeKey(entry, o.dir, name, isNew, asked, nil) }
	early := fetchBeforeKey(entry, o.dir, name, isNew, asked, seen)
	serve := func() (*ownerkey.Outcome, error) {
		read := seen
		seen = nil
		conn, sbID, view, err := openUnlockSeen(entry, name, isNew, rc, o.wait, read)
		if err != nil {
			return nil, err
		}
		// Its web names (webnames.go), at every unlock.
		names, dropped := webNames(name, view)
		sayWebNames(os.Stderr, name, names, dropped)
		// The account's signed statement of keys (#65, keys.go), at every
		// unlock: the TD applies it if a key it trusts signed it.
		pre := <-early
		if time.Since(pre.at) > beforeKeyFor {
			pre = <-fetch()
		}
		os.Stderr.Write(pre.notes.Bytes())
		statement := pre.statement
		size, vcpus, memoryGiB, err := pre.size, pre.vcpus, pre.memoryGiB, pre.err
		if err != nil {
			conn.Close()
			return nil, err
		}
		// The production verifier and nothing else: Intel's root of trust,
		// Intel's current collateral, every TCB level required UpToDate.
		v, err := policyset.Verifier(pols, vcpus, memoryGiB)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("%s was not unlocked: %w", name, err)
		}
		v.Collateral = collateral
		u := &ownerkey.Unlock{Verifier: v, Master: m, State: st, Name: name, SandboxID: sbID, New: isNew, FirstBoot: o.firstBoot,
			AuthorizedKeys: authorized, SetupScript: setup, Image: o.image, RegistryAuth: registryAuth, AcceptOlder: o.acceptOlder, AcceptNewer: o.acceptNewer, KnownHosts: o.pinHosts(name, domain),
			WebNames: names, KeyStatement: statement, Size: size, VCPUs: vcpus, MemoryGiB: memoryGiB, AcceptShape: o.acceptShape}
		return u.Serve(conn)
	}
	remake := func(left []string) error {
		time.Sleep(quoteCounted)
		if _, err := entry.run("rm", name, "--yes"); err != nil {
			return fmt.Errorf("%s stopped on its quote on machine %s and could not be removed to be made on another: %w", name, left[len(left)-1], err)
		}
		if err := st.DoneRequest(name); err != nil {
			return err
		}
		if err := create(left, false); err != nil && create(nil, false) != nil {
			again := ownerkey.Command("new " + name)
			return &nextErr{fmt.Errorf("%s was removed from machine %s, where its quote failed, and not made again on another machine: %w. Make it again later (%s)", name, left[len(left)-1], err, again), again}
		}
		return nil
	}
	res, err := serve()
	var left []string
	for try := 1; ; try++ {
		v, again := quoteFailed(entry, name, res, err)
		if !again {
			break
		}
		at := elsewhere(isNew, asked, v)
		if try > quoteRetries {
			if at != "" {
				left = append(left, at)
			}
			err = quoteGaveUp(name, isNew, try, v.Reason, left, err)
			break
		}
		if at == "" {
			fmt.Fprintf(os.Stderr, "%s's TD stopped before it sent its evidence: %s\nstarting %s again on its host, a new boot whose quote is checked as the first one's would have been (%d of %d)\n", name, ownerkey.Printable(v.Reason), name, try, quoteRetries)
		} else {
			left = append(left, at)
			fmt.Fprintf(os.Stderr, "%s's first boot stopped on its quote on machine %s: removing it and making it again on another machine (%d of %d)\n", name, at, try, quoteRetries)
			if err = remake(left); err != nil {
				res = nil
				break
			}
		}
		early = fetch()
		res, err = serve()
	}
	var up <-chan *sandboxView
	if err == nil && !(isNew && noWait(entryArgs)) {
		up = waitUp(entry, name, o.wait)
	}
	if err == nil {
		syncSSHPins(o, st, name, domain)
		if isNew || o.firstBoot {
			if err := st.DoneRequest(name); err != nil {
				fmt.Fprintf(os.Stderr, "note: %s's request id could not be dropped from your records (%v): a later new %s would continue this sandbox instead of saying it exists\n", name, err, name)
			}
		}
	}
	report(name, res, err, o)
	var final *sandboxView
	if err == nil && !(isNew && noWait(entryArgs)) {
		hostKey, image := res.HostKey, o.image
		if r := st.ByName(name); r != nil {
			if r.SSHHostKey != "" {
				hostKey = r.SSHHostKey
			}
			if image == "" {
				image = r.Image
			}
		}
		final, err = awaitRunning(entry, name, hostKey, image, o.wait, os.Stderr, up)
		if err == nil && (isNew || o.firstBoot) && script != "" && options.SetupDone != nil {
			err = options.SetupDone(name)
		}
	}
	if err == nil && res.Mode == proto.ModeTDX {
		// The quote at unlock is taken before the TD commits RTMR3 to the
		// secret and to its image (#112); the running sandbox's quote
		// shows both.
		fmt.Printf("  to check that the running sandbox is the TD you unlocked, running the image you asked for:\n    %s\n", verifyLine(o, name))
	}
	if err == nil && asJSON {
		var state *string
		if final != nil {
			state = &final.State
		} else if v, serr := showSandbox(entry, name); serr == nil && v.State != "" {
			state = &v.State
		}
		hostKey := res.HostKey
		if r := st.ByName(name); r != nil && r.SSHHostKey != "" {
			hostKey = r.SSHHostKey
		}
		writeBootJSON(jsonOut, bootResultOf(name, state, res, hostKey))
	}
	return err
}

func bootShape(entry *entryLink, name string, isNew bool, asked Asked, seen *sandboxView) (size string, vcpus, memoryGiB int, err error) {
	view := seen
	if view == nil {
		view, err = showSandbox(entry, name)
	}
	if err != nil {
		return "", 0, 0, fmt.Errorf("%s was not unlocked: could not read its vCPUs and memory at the platform, which its launch policy is computed from: %w", name, err)
	}
	size = view.Size
	if isNew {
		size = asked.Size
	}
	if proto.SizeGPUs(size) > 0 || !isNew && view.GPUs > 0 {
		return size, 0, 0, nil
	}
	vcpus, memoryGiB = view.VCPUs, view.MemoryGiB
	is := fmt.Sprintf("%d vCPUs and %d GiB of memory", vcpus, memoryGiB)
	switch {
	case vcpus < 1 || memoryGiB < 1:
		return "", 0, 0, fmt.Errorf("%s was not unlocked: the platform does not say how many vCPUs and how much memory it has (show %s --json), and its launch policy is computed from them", name, name)
	case !isNew || asked.VCPUs == 0 && asked.MemoryGiB == 0:
	case asked.AtLeast && (vcpus < asked.VCPUs || memoryGiB < asked.MemoryGiB):
		return "", 0, 0, fmt.Errorf("REFUSED: you asked for at least %d vCPUs and %d GiB of memory, and the platform made %s with %s: nothing was sent, and it is not unlocked. Remove it: rm %s --yes", asked.VCPUs, asked.MemoryGiB, name, is, name)
	case !asked.AtLeast && (vcpus != asked.VCPUs || memoryGiB != asked.MemoryGiB):
		return "", 0, 0, fmt.Errorf("REFUSED: you asked for the offer %s (%d vCPUs and %d GiB of memory), and the platform made %s with %s: nothing was sent, and it is not unlocked. Remove it: rm %s --yes", asked.Offer, asked.VCPUs, asked.MemoryGiB, name, is, name)
	}
	return size, vcpus, memoryGiB, nil
}

type beforeKey struct {
	at               time.Time
	notes            bytes.Buffer
	statement        string
	size             string
	vcpus, memoryGiB int
	err              error
}

const beforeKeyFor = time.Minute

func fetchBeforeKey(entry *entryLink, dir, name string, isNew bool, asked Asked, seen *sandboxView) <-chan *beforeKey {
	out := make(chan *beforeKey, 1)
	go func() {
		b := &beforeKey{at: time.Now()}
		shaped := make(chan struct{})
		go func() {
			b.size, b.vcpus, b.memoryGiB, b.err = bootShape(entry, name, isNew, asked, seen)
			close(shaped)
		}()
		b.statement = unlockStatement(entry.client(), dir, name, &b.notes)
		<-shaped
		out <- b
	}()
	return out
}

func takesLogins(entry *entryLink, st *ownerkey.State, name string) (running *sandboxView, hostKey string, read *sandboxView) {
	v, err := showSandbox(entry, name)
	if err != nil {
		return nil, "", nil
	}
	if v.State != "running" {
		return nil, "", v
	}
	if r := st.ByName(name); r != nil {
		hostKey = r.SSHHostKey
	}
	for try := 1; ; try++ {
		err := sshHandshake(entry.client(), name, hostKey, 10*time.Second)
		if err == nil {
			return v, hostKey, v
		}
		if errors.Is(err, errSSHHostKeyMismatch) || try == 4 {
			return nil, "", nil
		}
		time.Sleep(time.Duration(try) * 2 * time.Second)
	}
}

const quoteRetries = 2

const quoteStopWait, quoteStopEvery = 30 * time.Second, time.Second

const quoteCounted = 2 * time.Second

func quoteFailed(entry *entryLink, name string, res *ownerkey.Outcome, err error) (*sandboxView, bool) {
	if res == nil || res.Accepted || !errors.Is(err, ownerkey.ErrTDSilent) {
		return nil, false
	}
	for end := time.Now().Add(quoteStopWait); ; time.Sleep(quoteStopEvery) {
		v, err := showSandbox(entry, name)
		switch {
		case err != nil:
			return nil, false
		case v.State == "failed" || v.State == "stopped":
			return v, strings.Contains(v.Reason, "quote: ")
		case v.State != "starting" || time.Now().After(end):
			return nil, false
		}
	}
}

func elsewhere(isNew bool, asked Asked, v *sandboxView) string {
	if !isNew || asked.Offer != "" || proto.SizeGPUs(asked.Size) > 0 || v.GPUs > 0 || proto.SizeGPUs(v.Size) > 0 {
		return ""
	}
	return v.Machine
}

func quoteGaveUp(name string, isNew bool, boots int, why string, machines []string, err error) error {
	if len(machines) > 1 {
		rm := ownerkey.Command("rm " + name + " --yes")
		return &nextErr{fmt.Errorf("%s's TD stopped before it sent its evidence on each of the %d machines it was made on, %s (%w); the platform says: %s\nnone of them could make a quote, and nothing was sent to it. Its disk holds nothing yet: remove it (%s) and make it again later (%s)", name, len(machines), strings.Join(machines, ", "), err, ownerkey.Printable(why), rm, ownerkey.Command("new "+name)), rm}
	}
	err = fmt.Errorf("%s's TD stopped before it sent its evidence at each of %d boots (%w); the platform says: %s\nits host could not make a quote at any of the %d boots, and nothing was sent to it", name, boots, err, ownerkey.Printable(why), boots)
	if isNew {
		rm := ownerkey.Command("rm " + name + " --yes")
		return &nextErr{fmt.Errorf("%w. Its disk holds nothing yet: remove it (%s) and make it again (%s), which may place it on another host", err, rm, ownerkey.Command("new "+name)), rm}
	}
	start := ownerkey.Command("start " + name)
	return &nextErr{fmt.Errorf("%w. Its disk is on that host, so it starts only there: run %s again later", err, start), start}
}

func noWait(entryArgs []string) bool {
	return slices.Contains(entryArgs, "--no-wait") || slices.Contains(entryArgs, "-no-wait")
}

const sshLoginGrace = time.Minute

// preopenWait is how long the shared SSH connection opened as the wait for
// SSH logins begins waits at the entry point for the sandbox (Options.Up).
const preopenWait = 50 * time.Second

func awaitRunning(entry *entryLink, name, hostKey, image string, wait time.Duration, errw io.Writer, up <-chan *sandboxView) (*sandboxView, error) {
	fmt.Fprintf(errw, "Waiting for %s to take SSH logins (up to %v)...\n", name, wait)
	began := time.Now()
	state := "unknown"
	var running time.Time
	var refused error
	var waited *sandboxView
	// The shared SSH connection is opened now, while the sandbox comes up:
	// it waits at the entry point until the sandbox is carried, so it is
	// there by the time this returns. A long wait opens it again at running.
	if options.Up != nil {
		options.Up(name)
	}
	if up != nil {
		waited = <-up
	}
	for end := began.Add(wait); ; {
		v, err := waited, error(nil)
		if v == nil {
			v, err = showSandbox(entry, name)
		}
		waited = nil
		if err == nil {
			state = v.State
			switch v.State {
			case "running":
				if running.IsZero() {
					running = time.Now()
					if options.Up != nil && running.Sub(began) > preopenWait {
						options.Up(name)
					}
				}
				refused = sshHandshake(entry.client(), name, hostKey, 20*time.Second)
				if refused == nil {
					fmt.Fprintf(errw, "%s takes SSH logins now (after %v).\n", name, time.Since(began).Round(time.Second))
					return v, nil
				}
				if errors.Is(refused, errSSHHostKeyMismatch) {
					return v, fmt.Errorf("%s was unlocked and is running, but %v", name, refused)
				}
				if time.Since(running) > sshLoginGrace {
					return v, notTakingLogins(name, image, time.Since(running), refused)
				}
			case "starting", "unknown":
			default:
				return v, fmt.Errorf("%s was unlocked, but is %s: %s", name, v.State, v.Reason)
			}
		}
		if time.Now().After(end) {
			if refused != nil {
				return nil, notTakingLogins(name, image, time.Since(running), refused)
			}
			return nil, fmt.Errorf("%s was unlocked, but did not take SSH logins within %v (it is %s)", name, wait, state)
		}
		if state == "starting" {
			if waited = waitStarted(entry, name, time.Until(end)); waited != nil {
				continue
			}
		}
		time.Sleep(time.Second)
	}
}

func waitStarted(entry *entryLink, name string, d time.Duration) *sandboxView {
	out, err := entry.run("wait", name, "--json", "--timeout", d.Round(time.Second).String())
	if err != nil {
		return nil
	}
	var v sandboxView
	if json.Unmarshal([]byte(out), &v) != nil || v.State != "running" {
		return nil
	}
	return &v
}

func waitUp(entry *entryLink, name string, d time.Duration) <-chan *sandboxView {
	up := make(chan *sandboxView, 1)
	go func() {
		defer close(up)
		sess, err := entry.client().NewSession()
		if err != nil {
			return
		}
		defer sess.Close()
		var out bytes.Buffer
		sess.Stdout, sess.Stderr = &out, ownerWaitCut{sess}
		sess.Run(strings.Join([]string{"wait", name, "--json", "--timeout", d.Round(time.Second).String()}, " "))
		var v sandboxView
		if json.Unmarshal(out.Bytes(), &v) == nil && v.State != "" {
			up <- &v
		}
	}()
	return up
}

type ownerWaitCut struct{ sess *ssh.Session }

func (w ownerWaitCut) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("waiting for its owner's key")) {
		w.sess.Close()
	}
	return len(p), nil
}

func notTakingLogins(name, image string, d time.Duration, last error) error {
	msg := fmt.Sprintf("%s was unlocked and is running, but for %v no SSH handshake with it succeeded (last: %v): it does not take SSH logins", name, d.Round(time.Second), last)
	if image != "" {
		msg += fmt.Sprintf(".\n  It was made with --image %s. An image whose C library is older than the base's (Ubuntu 26.04, glibc 2.43) hides the libraries the base's sshd needs, and sshd cannot start a session; see \"What shows through from the base\" in https://github.com/hanlinai/trajrl-api/blob/main/docs/user-images.md", image)
	}
	return errors.New(msg)
}

// verifyLine is the command that checks the running sandbox name with the
// owner's key: sbxverify with every flag, or under trajrl "trajrl verify
// NAME -owner" with the flags this run was given (what came from trajrl's
// configuration, trajrl verify takes from there too).
func verifyLine(o *opts, name string) string {
	if ownerkey.Tool == "sbxkey" {
		return fmt.Sprintf("%s -entry %s -entry-key '%s' -name %s -owner-key %s %s",
			"sbx"+"verify", o.entry, o.entryKey, name, o.dir, "-policy "+strings.Join(o.policies, " -policy "))
	}
	line := ownerkey.Tool + " verify " + name
	if filepath.Clean(o.dir) == filepath.Clean(defaultDir()) {
		line += " -owner"
	} else {
		line += " -owner-key " + o.dir
	}
	if given["entry"] || given["entry-key"] {
		line += fmt.Sprintf(" -entry %s -entry-key '%s'", o.entry, o.entryKey)
	}
	if given["i"] && o.keyFile != "" {
		line += " -i " + o.keyFile
	}
	if given["policy"] {
		line += " -policy " + strings.Join(o.policies, " -policy ")
	}
	return line
}

func report(name string, res *ownerkey.Outcome, err error, o *opts) {
	if res == nil {
		return
	}
	if q := res.Quote; q != nil && q.PlatformTCB != "" {
		if err != nil && !res.Released {
			fmt.Fprintf(os.Stderr, "  Intel's rating: platform %s, TDX module %s, quoting enclave %s\n", q.PlatformTCB, q.ModuleTCBStatus, q.QETCBStatus)
		}
	}
	// The refused quote's own values, for trajrl (refused.go): output only.
	refusedQuote(os.Stderr, res, err)
	saveRefusedQuote(o.saveRefused, res, err)
	if res.Released && res.Mode != proto.ModeTDX {
		// Only a binary built with the tag "rehearsal" gets here.
		fmt.Printf("%s (%s): NO QUOTE, NOT VERIFIED: the disk secret was sent WITHOUT ATTESTATION (evidence mode %s).\n", name, res.SandboxID, res.Mode)
	} else if res.Released {
		q := res.Quote
		fmt.Printf("%s (%s): quote VERIFIED and the disk secret sent.\n", name, res.SandboxID)
		if q != nil {
			fmt.Printf("  platform %s (TDX module %s, quoting enclave %s); policy %q\n  MRTD  %s\n", q.PlatformTCB, q.ModuleTCBStatus, q.QETCBStatus, q.Policy, q.MRTD)
		}
	}
	if res.Released && res.GPU != nil {
		fmt.Printf("  GPU: %s\n", res.GPU.Summary())
	}
	for _, n := range res.Notes {
		fmt.Println("  note:", n)
	}
	if err != nil {
		return
	}
	if res.FirstBoot {
		fmt.Printf(`  first boot: the disk was formatted, boot epoch 1.
  SSH host key reported by the TD, pinned in %s:
    %s
%s`, o.knownHostPath, res.KnownHostsLine, sshHint(o, name))
		fmt.Println(imageRecorded(name, o.image))
		return
	}
	fmt.Printf("  unlocked: boot epoch %d confirmed.\n", res.Epoch)
}
