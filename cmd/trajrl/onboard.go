package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/tui"
)

var onboarding bool

func init() { handlers["onboard"] = onboardCmd }

type onboardReport struct {
	Ready bool       `json:"ready"`
	Setup []tui.Step `json:"setup"`
	Next  string     `json:"next"`
}

func onboardCmd(args []string) int {
	fs := flag.NewFlagSet(prog+" onboard", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the steps as one JSON object; ask nothing")
	yes := fs.Bool("y", false, "ask nothing; accept the launch policies this trajrl carries, if any, and add setup's lines for ssh root@NAME.DOMAIN to your ssh's config")
	fs.BoolVar(yes, "yes", false, "same as -y")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return fail(2, "usage: %s onboard [-y] [--json]", prog)
	}
	onboarding = true
	ask := !*yes && !*asJSON && interactive()
	if ask {
		restoreOnInterrupt()
	}
	p := painter(!*asJSON && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && term.IsTerminal(int(os.Stdout.Fd())))

	var rep onboardReport
	show := func(s tui.Step, text string) bool {
		rep.Setup = append(rep.Setup, s)
		if s.Status != "ok" && rep.Next == "" {
			rep.Next = s.Next
		}
		if !*asJSON {
			mark := p.paint("32", "✓")
			if s.Status == "fail" {
				mark = p.paint("31", "✗")
			} else if s.Status != "ok" {
				mark = p.paint("33", "✗")
			}
			fmt.Println(mark + " " + text)
		}
		return s.Status == "ok" || !ask
	}

	walk := func() bool {
		sign, signText := onboardSignIn()
		if sign.Status != "ok" && ask {
			if loginHere() == 0 {
				sign, signText = onboardSignIn()
			}
		}
		if !show(sign, signText) {
			return false
		}
		_, c := checkConfig()
		key, keyText := onboardSSHKey(c)
		if key.Status != "ok" && ask && c.Entry != "" && askSSHKey(c) {
			key, keyText = onboardSSHKey(c)
		}
		if !show(key, keyText) {
			return false
		}
		chs, _, _ := checkEntry(c, key.Status == "ok", sign.Status == "ok")
		entry := stepOf(chs[0])
		entryText := "Connected to the platform (" + c.Entry + ")"
		if entry.Status != "ok" {
			entryText = "Platform: " + entry.Message
		}
		if strings.HasPrefix(entry.Message, "not checked") {
			entryText = "Platform: not checked yet"
		}
		if !show(entry, entryText) {
			return false
		}
		for _, n := range chs[1:] {
			if !*asJSON {
				fmt.Println("  Notice: " + n.Message)
			}
		}
		disk, diskText := onboardDiskKey()
		if disk.Status != "ok" && ask && askDiskKey() {
			disk, diskText = onboardDiskKey()
		}
		if !show(disk, diskText) {
			return false
		}
		pol, polText := onboardPolicy()
		if pol.Status != "ok" && (ask || *yes) && acceptPolicy(ask) {
			pol, polText = onboardPolicy()
		}
		if !show(pol, polText) {
			return false
		}
		sshc, sshText, ok := onboardSSHConfig()
		if !ok {
			return true
		}
		if sshc.Status != "ok" && (*yes && !*asJSON || ask && yesNo("Add setup's lines to your ssh's config, so that ssh root@NAME (and VS Code, scp, git) reaches your sandboxes?")) && setupCmd([]string{"setup"}) == 0 {
			sshc, sshText, _ = onboardSSHConfig()
		}
		return show(sshc, sshText)
	}
	walk()
	rep.Ready = true
	for _, s := range rep.Setup {
		rep.Ready = rep.Ready && (s.Status == "ok" || s.Name == "ssh-config")
	}
	if rep.Ready {
		rep.Next = prog + " new"
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.SetEscapeHTML(false)
		e.Encode(rep)
	} else if rep.Ready {
		fmt.Println("Ready. next: " + p.paint("1", rep.Next))
	} else if strings.HasPrefix(rep.Next, prog+" onboard") {
		fmt.Println("next: " + p.paint("1", rep.Next))
	} else {
		fmt.Println("next: " + p.paint("1", rep.Next) + ", then " + prog + " onboard")
	}
	if !rep.Ready {
		return 1
	}
	return 0
}

type painter bool

func (p painter) paint(code, s string) string {
	if !p {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func stepOf(c check) tui.Step {
	next := ""
	if c.Status != "ok" {
		next = fixCommand(c.Fix)
	}
	return tui.Step{Name: c.Name, Status: c.Status, Message: c.Message, Next: next}
}

func onboardSignIn() (tui.Step, string) {
	chs, _ := checkSignIn()
	if chs == nil {
		return tui.Step{Name: "sign-in", Status: "fail", Message: "not signed in", Next: prog + " auth login"}, "Sign in: not yet"
	}
	s := stepOf(chs[0])
	if s.Status == "ok" {
		return s, strings.ToUpper(s.Message[:1]) + s.Message[1:]
	}
	return s, "Sign in: " + s.Message
}

func onboardSSHKey(c *config) (tui.Step, string) {
	ch, ok := checkSSHKey(c)
	s := stepOf(ch)
	if ok {
		if file, _ := c.identityFile(); file != "" {
			return s, "SSH key " + filepath.Base(file)
		}
		return s, "SSH key in your SSH agent"
	}
	if _, locked := c.identityFile(); len(locked) > 0 {
		s.Next = "ssh-add " + locked[0]
		return s, "SSH key: " + filepath.Base(locked[0]) + " has a passphrase; load it into your SSH agent"
	}
	s.Next = "ssh-keygen -t ed25519"
	return s, "SSH key: none on this machine"
}

func onboardDiskKey() (tui.Step, string) {
	s := stepOf(checkOwnerKey(keycmd.DefaultDir()))
	switch _, err := os.Stat(ownerkey.KeyFileIn(keycmd.DefaultDir())); {
	case s.Status == "ok":
		return s, "Disk key"
	case errors.Is(err, os.ErrNotExist):
		return s, "Disk key: none on this machine yet"
	}
	return s, "Disk key: " + s.Message
}

func onboardPolicy() (tui.Step, string) {
	s := stepOf(checkPolicies())
	switch {
	case s.Status == "ok":
		return s, "Launch policy accepted (" + s.Message + ")"
	case s.Status == "warn":
		return s, "Launch policy: none accepted yet"
	}
	return s, "Launch policy: " + s.Message
}

func onboardSSHConfig() (tui.Step, string, bool) {
	_, c := checkConfig()
	chs := checkSSHConfig(c)
	if len(chs) == 0 {
		return tui.Step{}, "", false
	}
	s := stepOf(chs[0])
	if s.Status == "ok" {
		return s, "ssh root@NAME." + c.Domain, true
	}
	return s, "ssh root@NAME." + c.Domain + ": not set up (optional: " + s.Next + " adds it; " + prog + " ssh NAME works without it)", true
}

func loginHere() int {
	var p pendingDevice
	if readJSONFile(devicePath(), &p) == nil && p.DeviceCode != "" && time.Now().Before(p.Expires) && p.Site == siteOf("") {
		fmt.Fprintf(os.Stderr, "A sign-in started before is still waiting: code %s, until %s.\n", p.UserCode, p.Expires.Local().Format("15:04"))
		if yesNo("Go on with it?") {
			fmt.Printf("Your one-time code: %s\nOpen %s on any device and enter the code.\nWaiting for you to approve it there...\n", p.UserCode, p.VerificationURI)
			return pollDevice(&p, false)
		}
	}
	return authLogin([]string{"login"})
}

func askSSHKey(c *config) bool {
	fmt.Fprintln(os.Stderr, "You log in to your sandboxes with your SSH key; none was found here.")
	for {
		f := askLine("Your SSH key file (Enter if you have none): ")
		if f == "" {
			return false
		}
		abs, err := filepath.Abs(homePath(f))
		if err != nil {
			continue
		}
		try := *c
		try.Identity = abs
		if ch, ok := checkSSHKey(&try); !ok {
			fmt.Fprintln(os.Stderr, "  "+oneLine(ch.Message))
			continue
		}
		c.Identity = abs
		return c.save() == nil
	}
}

func askDiskKey() bool {
	fmt.Fprintln(os.Stderr, "A disk key locks your sandboxes' disks. Only you hold it: the platform cannot read your disk.")
	switch choose("Disk key:", []string{"Make a new one", "Restore the one you made before, from its recovery phrase", "Not now"}) {
	case 0:
		keyCmd([]string{"key", "init"})
	case 1:
		keyCmd([]string{"key", "restore"})
	default:
		return false
	}
	fmt.Println()
	return true
}

func acceptPolicy(ask bool) bool {
	files := publishedPolicies()
	if ask {
		fmt.Fprintf(os.Stderr, "A launch policy is what your machine checks a sandbox against (its Intel TDX measurements) before it hands that sandbox your disk key.\n")
	}
	if len(files) > 0 {
		if ask && !yesNo(fmt.Sprintf("Accept TrajRL's published launch policies (%d, carried by this %s)?", len(files), prog)) {
			return false
		}
		if err := addPublished(files); err != nil {
			fail(0, "%v", err)
			return false
		}
		return true
	}
	for ask {
		f := askLine("The launch policy file you were given (Enter to skip): ")
		if f == "" {
			return false
		}
		if policyCmd([]string{"policy", "add", homePath(f)}) == 0 {
			return true
		}
	}
	return false
}

func homePath(f string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(f, "~/") {
		return filepath.Join(home, f[2:])
	}
	return f
}

func restoreOnInterrupt() {
	fd := int(os.Stdin.Fd())
	st, err := term.GetState(fd)
	if err != nil {
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		term.Restore(fd, st)
		fmt.Fprintln(os.Stderr)
		os.Exit(130)
	}()
}
