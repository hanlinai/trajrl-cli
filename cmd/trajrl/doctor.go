package main

// trajrl doctor (#118 B51): a self-check of this machine's setup. Each
// check is ok, warn or fail, with a one-line fix; exit 1 on any fail. The
// platform's notices (whoami --json) are lines of their own, info. The
// entry point is asked at most three times (whoami --json, plain whoami
// where that failed, ssh-key statement --json), each time given up after
// doctorTimeout. Nothing is changed and no passphrase is asked.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hanlinai/trajrl-cli/internal/attest"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/sshsetup"
	"github.com/hanlinai/trajrl-cli/internal/userverify"
)

// doctorTimeout bounds each question to the entry point.
var doctorTimeout = 10 * time.Second

// check is one line of doctor's.
type check struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok, warn, fail; info for a notice
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

type doctorReport struct {
	OK     bool    `json:"ok"`
	Checks []check `json:"checks"`
}

// doctorCmd is "doctor [--json]".
func doctorCmd(args []string) int {
	fs := flag.NewFlagSet(prog+" doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return fail(2, "usage: %s doctor [--json]", prog)
	}
	rep := doctor()
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.Encode(rep)
	} else {
		for _, c := range rep.Checks {
			fmt.Printf("%-4s  %-12s  %s\n", c.Status, c.Name, c.Message)
			if c.Fix != "" {
				fmt.Printf("%-4s  %-12s  fix: %s\n", "", "", c.Fix)
			}
		}
	}
	if !rep.OK {
		return 1
	}
	return 0
}

// doctor runs every check.
func doctor() doctorReport {
	var rep doctorReport
	cfg, c := checkConfig()
	key, keyOK := checkSSHKey(c)
	rep.Checks = append(rep.Checks, cfg, key)
	sign, signedIn := checkSignIn()
	rep.Checks = append(rep.Checks, sign...)
	entry, reached, w := checkEntry(c, keyOK, signedIn)
	rep.Checks = append(rep.Checks, entry...)
	rep.Checks = append(rep.Checks, checkSSHConfig(c)...)
	rep.Checks = append(rep.Checks, checkOwnerKey(keycmd.DefaultDir()), checkRecoveryKey(c, reached), checkPolicies(), checkVersion(w, reached))

	rep.OK = true
	for _, ch := range rep.Checks {
		rep.OK = rep.OK && ch.Status != "fail"
	}
	return rep
}

func checkConfig() (check, *config) {
	setup := prog + " auth login"
	c, err := loadConfig()
	var ch check
	switch {
	case err != nil && strings.Contains(err.Error(), "is not set up"):
		ch = check{"config", "fail", configPath() + " does not exist: this machine is not set up", setup}
	case err != nil:
		ch = check{"config", "fail", err.Error(), "run " + setup + " again, or fix the file"}
	case c.Entry == "" || c.EntryKey == "":
		ch = check{"config", "fail", configPath() + " names no entry point or no entry key", "run " + setup + " again"}
	case c.Domain == "":
		ch = check{"config", "warn", configPath() + ": no domain for sandbox names, so ssh NAME cannot work", "run " + prog + " setup again (without flags it uses what it saved)"}
	default:
		ch = check{"config", "ok", fmt.Sprintf("%s: entry point %s, domain %s", configPath(), c.Entry, c.Domain), ""}
	}
	if c == nil {
		c = &config{}
	}
	return ch, c
}

func checkSSHKey(c *config) (check, bool) {
	if file, locked := c.identityFile(); file != "" {
		b, err := os.ReadFile(file)
		var pm *ssh.PassphraseMissingError
		if err != nil {
			return check{"ssh-key", "fail", err.Error(), "give the key file again: " + prog + " setup -i KEYFILE"}, false
		}
		if _, err = ssh.ParsePrivateKey(b); errors.As(err, &pm) {
			return check{"ssh-key", "fail", file + " has a passphrase, which " + prog + " does not ask for", "load it into your SSH agent: ssh-add " + file}, false
		} else if err != nil {
			return check{"ssh-key", "fail", file + ": " + err.Error(), "give another key file: " + prog + " setup -i KEYFILE"}, false
		}
		return check{"ssh-key", "ok", file, ""}, true
	} else if userverify.AgentHasKeys() {
		return check{"ssh-key", "ok", "your SSH agent's keys", ""}, true
	} else if cred, _ := activeCredentials(); cred != nil {
		return check{"ssh-key", "warn", noAccessKey(locked).Error(), "give your key at your first new: " + prog + " new NAME -i KEYFILE"}, false
	} else {
		return check{"ssh-key", "fail", noKey(locked).Error(), prog + " auth login"}, false
	}
}

func checkSignIn() ([]check, bool) {
	cred, _ := activeCredentials()
	if cred == nil {
		return nil, false
	}
	if a, err := tokenAccount(cred.Site, cred.Token); err != nil {
		return []check{{"sign-in", "fail", oneLine(err.Error()), prog + " auth login"}}, false
	} else {
		return []check{{"sign-in", "ok", "signed in as " + a + " at " + cred.Site, ""}}, true
	}
}

func checkEntry(c *config, keyOK, signedIn bool) ([]check, bool, whoami) {
	setup := prog + " auth login"
	switch {
	case c.Entry == "" || c.EntryKey == "":
		return []check{{"entry", "warn", "not checked: no entry point configured", setup}}, false, whoami{}
	case !keyOK && !signedIn:
		return []check{{"entry", "warn", "not checked: not signed in", setup}}, false, whoami{}
	}
	out, said, err := entryOutputWithin(c, doctorTimeout, "whoami", "--json")
	if err != nil && !errors.Is(err, errNoAnswer) {
		// An entry point older than whoami --json, or one that
		// cannot be reached: the plain question says which.
		out, said, err = entryOutputWithin(c, doctorTimeout, "whoami")
	}
	switch {
	case errors.Is(err, errNoAnswer):
		return []check{{"entry", "fail", fmt.Sprintf("%s did not answer within %s", c.Entry, doctorTimeout),
			"check your network, then " + prog + " auth login"}}, false, whoami{}
	case err != nil && strings.Contains(said, "host key mismatch"):
		return []check{{"entry", "fail", c.Entry + " answered with another host key than the one pinned in " + configPath(),
			"compare with the entry point's key on the website's Settings page; if it changed there, run " + prog + " auth login -site URL, URL the website you sign in at"}}, false, whoami{}
	case err != nil:
		return []check{{"entry", "fail", oneLine(err.Error()), "check the entry point's address and your SSH key, then " + prog + " setup again"}}, false, whoami{}
	}
	w, ok := parseWhoami(out)
	if !ok {
		w.Name = strings.TrimSpace(string(out))
	}
	chs := []check{{"entry", "ok", fmt.Sprintf("%s answered with the pinned host key; you are %s", c.Entry, w.Name), ""}}
	// What the platform has to tell the account: no fix, not a
	// failure.
	for _, n := range w.Notices {
		chs = append(chs, check{"notice", "info", n, ""})
	}
	return chs, true, w
}

// Your ssh's lines for "ssh root@NAME.DOMAIN": setup's, through trajrl
// proxy. An older setup's go through the entry point with ProxyJump,
// which it no longer answers.
func checkSSHConfig(c *config) []check {
	if c.Domain == "" {
		return nil
	}
	path := filepath.Join(sshDirOf(c.SSHDir), "config")
	again := prog + " setup (run it again: it replaces the lines)"
	switch shape, err := sshsetup.Installed(path, c.Domain); {
	case err != nil:
		return []check{{"ssh-config", "warn", oneLine(err.Error()), again}}
	case shape == sshsetup.Legacy:
		return []check{{"ssh-config", "warn", fmt.Sprintf("%s: an older setup's lines for *.%s go through the entry point with ProxyJump, which it no longer answers: ssh root@NAME.%s fails (%s ssh NAME works)", path, c.Domain, c.Domain, prog), again}}
	case shape == sshsetup.NotInstalled:
		return []check{{"ssh-config", "warn", fmt.Sprintf("%s has no lines of setup's for *.%s: ssh root@NAME.%s (and VS Code, scp, git) cannot reach your sandboxes (%s ssh NAME can)", path, c.Domain, c.Domain, prog), prog + " setup"}}
	default:
		return []check{{"ssh-config", "ok", fmt.Sprintf("%s: ssh root@NAME.%s goes through %s proxy", path, c.Domain, prog), ""}}
	}
}

func checkOwnerKey(dir string) check {
	kf := ownerkey.KeyFileIn(dir)
	if err := ownerkey.KeyFileShape(kf); errors.Is(err, os.ErrNotExist) {
		return check{"owner-key", "warn", "no key file at " + kf + ": you cannot create, start or unlock a sandbox here",
			prog + " key init (a new key), or " + prog + " key restore (from your recovery phrase)"}
	} else if err != nil {
		return check{"owner-key", "fail", oneLine(err.Error()), "restore it from your recovery phrase: " + prog + " key restore"}
	} else if fi, _ := os.Stat(kf); runtime.GOOS != "windows" && fi != nil && fi.Mode().Perm()&0o077 != 0 {
		return check{"owner-key", "warn", fmt.Sprintf("%s can be read by others (mode %v)", kf, fi.Mode().Perm()), "chmod 600 " + kf}
	}
	return check{"owner-key", "ok", kf + " (sealed under your passphrase; your written recovery phrase is not checked here)", ""}
}

func checkRecoveryKey(c *config, reached bool) check {
	if !reached {
		return check{"recovery-key", "warn", "not checked: the entry point was not reached", "fix entry above, then " + prog + " doctor again"}
	} else if out, _, err := entryOutputWithin(c, doctorTimeout, "ssh-key", "statement", "--json"); err != nil {
		return check{"recovery-key", "warn", "not checked: " + oneLine(err.Error()), prog + " keys list"}
	} else if l, err := keycmd.LatestStatement(out, keycmd.DefaultDir(), io.Discard); err != nil {
		return check{"recovery-key", "warn", "not checked: " + oneLine(err.Error()), prog + " keys list"}
	} else if l.Signed == "" {
		return check{"recovery-key", "warn", l.Account + " has no signed statement of keys yet, so no recovery key", prog + " recovery-key init"}
	} else if l.Statement.Recovery == "" {
		return check{"recovery-key", "warn", fmt.Sprintf("statement %d of %s's keys has no recovery key: a lost laptop loses its sandboxes", l.Statement.Seq, l.Account),
			prog + " recovery-key init, then " + prog + " keys sync --all"}
	} else {
		return check{"recovery-key", "ok", fmt.Sprintf("statement %d of %s's keys names a recovery key; %s keys status shows which sandboxes applied it", l.Statement.Seq, l.Account, prog), ""}
	}
}

func checkPolicies() check {
	files, err := policies()
	var bad, good []string
	for _, f := range files {
		if _, perr := attest.LoadPolicy(f); perr != nil {
			bad = append(bad, filepath.Base(f))
		} else {
			good = append(good, strings.TrimSuffix(filepath.Base(f), ".json"))
		}
	}
	switch {
	case err != nil:
		return check{"policies", "fail", err.Error(), prog + " policy list"}
	case len(bad) > 0:
		return check{"policies", "fail", fmt.Sprintf("not usable in %s: %s", policyDir(), strings.Join(bad, " ")), prog + " policy rm NAME, then " + prog + " policy add FILE"}
	case len(good) == 0 && len(publishedPolicies()) > 0:
		return check{"policies", "warn", "no launch policy in " + policyDir() + ": new, start, unlock and verify need one", prog + " onboard -y (accepts the ones this " + prog + " carries)"}
	case len(good) == 0:
		return check{"policies", "warn", "no launch policy in " + policyDir() + ": new, start, unlock and verify need one", prog + " policy add FILE"}
	}
	return check{"policies", "ok", strings.Join(good, " "), ""}
}

func checkVersion(w whoami, reached bool) check {
	switch {
	case !reached:
		return check{"version", "ok", prog + " " + version + " (not compared: the entry point was not reached)", ""}
	case w.TrajrlRelease == "":
		return check{"version", "ok", prog + " " + version + " (not compared: the entry point is older than one that reports its version)", ""}
	case newerVersion(w.TrajrlRelease, version):
		return check{"version", "warn", fmt.Sprintf("%s %s is older than the current release, %s (entry point %s)", prog, version, w.TrajrlRelease, w.EntryVersion), prog + " update"}
	}
	return check{"version", "ok", fmt.Sprintf("%s %s; the entry point (%s) names %s as the current release", prog, version, w.EntryVersion, w.TrajrlRelease), ""}
}

// oneLine is the first line of s.
func oneLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}

func fixCommand(fix string) string {
	if i := strings.Index(fix, prog+" "); i >= 0 {
		fix = fix[i:]
	} else if i := strings.LastIndex(fix, ": "); i >= 0 {
		fix = fix[i+2:]
	}
	for _, sep := range []string{",", " (", " again"} {
		fix, _, _ = strings.Cut(fix, sep)
	}
	return fix
}
