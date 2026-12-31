// trajrl is the command line of a TrajRL sandbox's owner (#123): one
// program for what has to happen on the owner's own machine (the disk key,
// verifying a sandbox, its pinned host key for ssh and its API) and, for
// everything else, the platform's entry point, whose commands it forwards
// as they are.
//
//	trajrl setup -entry HOST:PORT -entry-key 'ssh-ed25519 AAAA...'
//	trajrl new web            create web, verify its TD, unlock its first boot
//	trajrl ls --json          any other command: the entry point's
//	trajrl help               every command: its own (commands.go), the platform's (platform.go)
//
// Its own commands are the old programs' (internal/cli: sbxkey, sbxverify,
// sbxapi), with the entry point, its key, your SSH key and the domain from
// its configuration (config.go) and the policies from its policy
// directory. The old programs are also here as they are: trajrl sbxkey ...
// See docs/cli.md.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/apicmd"
	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/cli/verifycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/passsource"
)

// version is trajrl's version, set here in the source (no -X at build).
const version = "0.7.26"

// prog is the name the program goes by in what it prints: trajrl, or stator when it is run by that name (a link or
// a copy named stator, which the installers add). Stator is the product's new name; both names are one program, with
// the same files, settings and environment variables.
var prog = progName(os.Args[0], os.Getenv("TRAJRL_AS"))

// progNames are the names the program is run by. Where it reads a name back (its proxy's lines, a command line
// pasted into its arguments), it takes either.
var progNames = []string{"trajrl", "stator"}

// brand is the product's name in what the program prints: TrajRL, or Stator when it is run as stator.
var brand = map[string]string{"trajrl": "TrajRL", "stator": "Stator"}[prog]

// progName is the name to go by for a program started as arg0. Where a link cannot carry the name (Windows,
// whose stator.cmd starts trajrl.exe), the starter says it in TRAJRL_AS.
func progName(arg0, as string) string {
	if as == "stator" {
		return "stator"
	}
	name := arg0
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	if strings.TrimSuffix(strings.ToLower(name), ".exe") == "stator" {
		return "stator"
	}
	return "trajrl"
}

func main() {
	ownerkey.Setting, ownerkey.NewKey, ownerkey.Forget = passphraseSetting, newKeyPassphrase, passsource.Forget
	autoUpdate(os.Args[1:])
	os.Exit(run(os.Args[1:]))
}

// handlers are the commands of the table, by name.
var handlers = map[string]func(args []string) int{
	"auth":         authCmd,
	"setup":        setupCmd,
	"key":          keyCmd,
	"keys":         keysCmd,
	"recovery-key": keysCmd,
	"new":          bootCmd,
	"start":        bootCmd,
	"restart":      bootCmd,
	"unlock":       bootCmd,
	"keep":         keepCmd,
	"known-hosts":  knownHostsCmd,
	"rename":       renameCmd,
	"verify":       verifyCmd,
	"ssh":          sshCmd,
	"proxy":        proxyCmd,
	"exec":         execCmd,
	"cp":           cpCmd,
	"policy":       policyCmd,
	"share":        shareCmd,
	"doctor":       doctorCmd,
	"skills":       skillsCmd,
	"version":      versionCmd,
	"help":         helpCmd,
	"entry":        func(args []string) int { return forwardCmd(args[1:]) },
	"sbxkey":       legacy,
	"sbxverify":    legacy,
	"sbxapi":       legacy,
}

// rehearsalScreen is set only in a binary built with the tag "rehearsal"
// (rehearsal.go): it takes the screen's rehearsal flag off args.
var rehearsalScreen func(args []string) []string

// screenFlags are added after the command word of the screen's commands,
// by command: none, but in a rehearsal build started for the rehearsal.
var screenFlags map[string][]string

// run is trajrl with the arguments args; it returns the exit status (the
// old programs' code exits by itself).
func run(args []string) int {
	if name := os.Getenv(preopenName); name != "" {
		os.Unsetenv(preopenName)
		preopenShared(name)
		return 0
	}
	if rehearsalScreen != nil {
		args = rehearsalScreen(args)
	}
	if len(args) == 0 || args[0] != "sbxkey" && args[0] != "sbxverify" && args[0] != "sbxapi" {
		useKeyDir(args)
	}
	if len(args) == 0 {
		return noArgs()
	}
	if words, ok := helpFor(args); ok {
		ownerkey.Tool = prog
		return commandHelp(words)
	}
	if have, _ := policies(); len(have) > 0 && !slices.Contains([]string{"proxy", "policy", "version", "help", "update", "-h", "-help", "--help", "-version", "--version"}, args[0]) {
		if err := adoptCarried(); err != nil {
			fmt.Fprintf(os.Stderr, "note: the published launch policies this %s carries could not all be added: %v\n", prog, err)
		}
	}
	if args[0] != "proxy" && args[0] != "skills" {
		refreshSkills()
	}
	switch args[0] {
	case "-h", "-help", "--help":
		help(os.Stdout)
		return 0
	case "-version", "--version":
		args = []string{"version"}
	}
	if args[0] != "sbxkey" && args[0] != "sbxverify" && args[0] != "sbxapi" {
		jsonMode = clierr.WantsJSON(args)
	}
	if strings.ContainsAny(args[0], " \t\n") {
		// A command is one word: "trajrl 'new web --size h100x2'" would
		// otherwise reach the entry point as that command line, past
		// trajrl's own checks (a GPU rental's confirmation among them).
		return fail(clierr.Usage, "%q is one quoted word, not a command; run it without the quotes: %s %s", args[0], prog, args[0])
	}
	if w := args; len(w) > 1 {
		if w[0] == "entry" {
			w = w[1:]
		}
		switch {
		case w[0] == "start" || w[0] == "unlock" || w[0] == "stop" || w[0] == "restart" || w[0] == "rm" || w[0] == "rename":
			closeShared(w[1:])
		case w[0] == "snapshot" && len(w) > 2 && w[1] == "restore":
			closeShared(w[2:])
		}
	}
	h := handlers[args[0]]
	if h == nil {
		// Several commands typed on one line are refused here, not sent
		// to the entry point as one (entry.go); "trajrl entry ..." sends
		// anything as it is.
		if severalCommands(args) {
			return fail(clierr.Usage, "this looks like several commands on one line (%q); run them one per line, e.g. %s ls, then %s whoami", joinArgs(args), prog, prog)
		}
		if args[0] == "rm" {
			return rmCmd(args)
		}
		return forwardCmd(args)
	}
	if args[0] != "sbxkey" && args[0] != "sbxverify" && args[0] != "sbxapi" {
		ownerkey.Tool = prog
	}
	switch args[0] {
	case "exec", "cp", "new", "start", "restart", "unlock", "verify", "keys", "recovery-key":
		if keyFileMissing(args) {
			return fail(clierr.Usage, "-i needs your SSH private key file: -i KEYFILE")
		}
	}
	return h(args)
}

// jsonMode: --json was given to one of trajrl's own commands: fail says
// its error as {"error": "...", "code": N} on stderr.
var jsonMode bool

// fail says err as trajrl, or with --json as one JSON object, and returns
// status (clierr: 1 failed, 2 usage, 3 needs the owner, 255 transport).
func fail(status int, format string, a ...any) int {
	msg, next := fmt.Sprintf(format, a...), ""
	if strings.Contains(msg, "is not set up") {
		next = prog + " auth login"
	}
	return failNext(status, next, "%s", msg)
}

func failNext(status int, next, format string, a ...any) int {
	clierr.WriteNext(os.Stderr, prog, jsonMode, status, fmt.Sprintf(format, a...), next)
	return status
}

// versionCmd is "version [--json]".
func versionCmd(args []string) int {
	switch {
	case len(args) == 1:
		fmt.Println(prog, version)
		return 0
	case len(args) == 2 && clierr.IsJSONFlag(args[1]):
		// min_entry: the oldest entry point this trajrl works with; there
		// is no such notion yet, so null.
		return printJSON(struct {
			Version  string  `json:"version"`
			MinEntry *string `json:"min_entry"`
		}{version, nil})
	}
	return fail(clierr.Usage, "usage: %s version [--json]", prog)
}

// printJSON prints v as one line on stdout.
func printJSON(v any) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	return 0
}

// legacy is "trajrl sbxkey|sbxverify|sbxapi ARGS": the old program as it
// is, its name its own.
func legacy(args []string) int {
	os.Args = append([]string{args[0]}, args[1:]...)
	switch args[0] {
	case "sbxkey":
		keycmd.MainWith(args[1:], keycmd.Options{})
	case "sbxverify":
		verifycmd.MainWith(args[1:], verifycmd.Options{})
	default:
		apicmd.MainWith(args[1:], apicmd.Options{})
	}
	return 0
}

// keyOptions are sbxkey's defaults from the configuration and the policy
// directory.
func keyOptions(c *config, argsAfterName bool) keycmd.Options {
	pols, err := policies()
	if err != nil {
		fail(0, "%v", err)
	}
	id, _ := c.identityFile()
	return keycmd.Options{Entry: c.Entry, EntryKey: c.EntryKey, Identity: id, Domain: c.Domain,
		Policies: pols, NoPolicy: noPolicy(), ArgsAfterName: argsAfterName}
}

// keyCmd is "key init|restore|backup-check": sbxkey's.
func keyCmd(args []string) int {
	if len(args) > 1 && args[1] == "passphrase" {
		return keyPassphraseCmd(args[1:])
	}
	if len(args) > 1 && args[1] == "replace" {
		return keyReplaceCmd(args[1:])
	}
	if len(args) < 2 || !(args[1] == "init" || args[1] == "restore" || args[1] == "backup-check") {
		return fail(2, "usage: %s key init|restore|backup-check [-dir DIR] [-passphrase-file FILE] [-from FILE] | key passphrase [bw|bws|op|keychain|fido2 [-spare] [-with-pin]|command|typed [WHICH]] | key replace NAME -to DIR [-y]", prog)
	}
	keycmd.MainWith(args[1:], keyOptions(loadConfigOrEmpty(), false))
	return 0
}

// bootCmd is new, start, restart, unlock and known-hosts: sbxkey's; start,
// restart and unlock take their flags after NAME too.
func bootCmd(args []string) int {
	restart := args[0] == "restart"
	if restart {
		args = append([]string{"start"}, args[1:]...)
	}
	c := loadConfigOrEmpty()
	if args[0] != "known-hosts" && !givenFlag(args, "h") && !givenFlag(args, "help") && (len(args) > 1 || args[0] == "new") {
		if err := needAccessKey(c, args); err != nil {
			return fail(1, "%v", err)
		}
	}
	if args[0] == "new" {
		args = withKeyFirst(args)
	}
	if args[0] == "new" {
		args = newFirst(args)
	}
	o := keyOptions(c, args[0] == "start" || args[0] == "unlock")
	// --json, before NAME or after it (new: among the platform's flags,
	// taken off them there), is trajrl's: one object on stdout.
	o.JSON = args[0] != "known-hosts" && clierr.WantsJSON(args[1:])
	o.Restart = restart
	o.Up = preopen
	o.SetupDone = func(name string) error { return setupDone(c, name, setupWait) }
	if chs := checkSSHConfig(c); len(chs) > 0 && chs[0].Status != "ok" {
		o.NoSSHConfig = true
	}
	if args[0] == "start" || args[0] == "unlock" {
		o.Ready = bootReady(args[0], interactive() && !o.JSON)
		o.NotConfidential = notConfidentialSandbox(c)
	}
	keycmd.MainWith(args, o)
	if args[0] == "new" {
		if name, _ := keycmd.NameOfNew(args); name != "" {
			setCurrent(name)
		}
	}
	return 0
}

// joinArgs is how a command line is shown.
func joinArgs(args []string) string { return strings.Join(args, " ") }

func withKeyFirst(args []string) []string {
	key := ""
	rest := []string{args[0]}
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-i" || a == "--i") && i+1 < len(args):
			key = args[i+1]
			i++
		case strings.HasPrefix(a, "-i="), strings.HasPrefix(a, "--i="):
			_, key, _ = strings.Cut(a, "=")
		default:
			rest = append(rest, a)
		}
	}
	if key == "" {
		return args
	}
	return append([]string{args[0], "-i", key}, rest[1:]...)
}
