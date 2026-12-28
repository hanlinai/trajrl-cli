package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/cli/verifycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

// verifyCmd is "verify NAME [-owner] [--json]": sbxverify, with the entry
// point, your key and the policies from trajrl's configuration. "verify
// --all" runs it again for every running sandbox of "ls --json" and fails
// if any one does.
func verifyCmd(args []string) int {
	var rest []string
	all := false
	for _, a := range args[1:] {
		if a == "--all" || a == "-all" {
			all = true
			continue
		}
		rest = append(rest, a)
	}
	c := loadConfigOrEmpty()
	if err := needAccessKey(c, args); err != nil {
		return fail(1, "%v", err)
	}
	if all {
		return verifyAll(c, rest)
	}
	pols, err := policies()
	if err != nil {
		return fail(1, "%v", err)
	}
	id, _ := c.identityFile()
	verifycmd.MainWith(rest, verifycmd.Options{Prog: prog, Entry: c.Entry, EntryKey: c.EntryKey, Identity: id,
		Policies: pols, NoPolicy: noPolicy(), ArgsAfterName: true, OwnerDir: keycmd.DefaultDir(),
		Ready: bootReady("verify", interactive() && !clierr.WantsJSON(rest)), NotConfidential: notConfidentialSandbox(c)})
	return 0
}

func verifyAll(c *config, rest []string) int {
	owner, pass := false, false
	for _, a := range rest {
		switch {
		case a == "-owner" || a == "--owner" || strings.HasPrefix(a, "-owner-key") || strings.HasPrefix(a, "--owner-key"):
			owner = true
		case strings.HasPrefix(a, "-passphrase-file") || strings.HasPrefix(a, "--passphrase-file"),
			strings.HasPrefix(a, "-passphrase-cmd") || strings.HasPrefix(a, "--passphrase-cmd"):
			pass = true
		}
	}
	if !pass && os.Getenv(ownerkey.PassphraseFileEnv) == "" && os.Getenv(ownerkey.PassphraseCmdEnv) == "" {
		if owner {
			return fail(clierr.NeedsOwner, "verify --all -owner asks for no passphrase: give -passphrase-file FILE or %s, or -passphrase-cmd COMMAND or %s", ownerkey.PassphraseFileEnv, ownerkey.PassphraseCmdEnv)
		}
		if _, err := os.Stat(ownerkey.KeyFileIn(keycmd.DefaultDir())); err == nil {
			return fail(clierr.NeedsOwner, "verify --all checks the sandboxes you unlocked against your key, and asks for no passphrase: give -passphrase-file FILE or %s, or -passphrase-cmd COMMAND or %s", ownerkey.PassphraseFileEnv, ownerkey.PassphraseCmdEnv)
		}
	}
	out, err := entryOutput(c, "ls", "--json")
	if err != nil {
		return fail(255, "%v", err)
	}
	var list []platformView
	if err := json.Unmarshal(out, &list); err != nil {
		return fail(255, "ls --json: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(255, "%v", err)
	}
	var failed, plain []string
	n := 0
	for _, v := range list {
		if v.State != "running" {
			continue
		}
		if p, err := v.plain(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", prog, err)
		} else if p {
			plain = append(plain, v.Name)
			continue
		}
		n++
		cmd := exec.Command(self, append([]string{"verify", v.Name}, rest...)...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				return fail(255, "%v", err)
			}
			failed = append(failed, v.Name)
		}
	}
	if len(plain) > 0 {
		fmt.Fprintf(os.Stderr, "%s: not checked, non-confidential GPU sandboxes with nothing to verify: %s\n", prog, strings.Join(plain, " "))
	}
	if len(failed) > 0 {
		return fail(1, "%d of %d running sandboxes NOT VERIFIED: %s", len(failed), n, strings.Join(failed, " "))
	}
	if n == 0 && len(plain) > 0 {
		fmt.Fprintf(os.Stderr, "%s: no confidential sandbox is running: nothing was verified\n", prog)
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s: %d running sandboxes, every one VERIFIED\n", prog, n)
	return 0
}
