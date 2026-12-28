package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/sbxapi"
	"github.com/hanlinai/trajrl-cli/internal/tui"
)

// stateWaitingForKey is the state "ls" gives a sandbox whose TD waits for
// its owner's key (internal/control's StateWaitingForKey).
const stateWaitingForKey = "waiting for its owner's key"

func init() {
	handlers["status"] = statusCmd
	handlers["dashboard"] = dashboardCmd
	handlers["tui"] = dashboardCmd
}

// statusCmd is "status [--json]": the entry point's "ls --json" merged
// with this machine's records, and the command to run next, under the
// platform's notices (whoami --json) if it has any. The screen (trajrl
// dashboard) shows the same data, without the notices.
func statusCmd(args []string) int {
	fs := flag.NewFlagSet(prog+" status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return fail(2, "usage: %s status [--json]", prog)
	}
	// The notices, asked beside ls: none if the entry point cannot say.
	said := make(chan []string, 1)
	go func() {
		c, err := loadConfig()
		if err != nil {
			said <- nil
			return
		}
		said <- notices(c, noticeTimeout)
	}()
	st, err := loadStatus()
	if err != nil {
		return fail(255, "%v", err)
	}
	if st.Configured {
		st.Notices = <-said
	}
	code := 0
	if !st.Configured {
		code = 1
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		e.Encode(st)
		return code
	}
	if !st.Configured {
		return fail(code, "%s", st.Message)
	}
	defer func() {
		for _, s := range st.Sandboxes {
			if s.Next == st.Next {
				return
			}
		}
		if st.Next != "" {
			fmt.Println("\nnext: " + st.Next)
		}
	}()
	for _, n := range st.Notices {
		fmt.Println("Notice: " + n)
	}
	if len(st.Notices) > 0 {
		fmt.Println()
	}
	if len(st.Sandboxes) == 0 && st.Next != "" {
		fmt.Printf("No sandboxes at %s.\n", st.Entry)
		return 0
	}
	if len(st.Sandboxes) == 0 {
		fmt.Printf("No sandboxes at %s. Make one with: %s new NAME\n", st.Entry, prog)
		return 0
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSTATE\tSIZE\tNEEDS YOU\tVERIFIED\tURL")
	var next, later []string
	for _, s := range st.Sandboxes {
		need, ver := "", "no"
		if s.WaitingForKey {
			need = "unlock"
		}
		if s.NotConfidential {
			ver = "not confidential"
		}
		if s.VerifiedHostKey {
			ver = "yes"
			if s.LastVerified != nil {
				ver += " " + s.LastVerified.Local().Format("2006-01-02 15:04")
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, s.State, s.Size, need, ver, s.URL)
		if s.WaitingForKey {
			next = append(next, s.Next)
		} else if s.Next != "" {
			later = append(later, s.Next)
		}
	}
	w.Flush()
	next = append(next, later...)
	if len(next) > 0 {
		fmt.Println("\nNext:")
		for _, n := range next {
			fmt.Println("  " + n)
		}
	}
	return 0
}

// loadStatus is the status of the configured account's sandboxes. Not set
// up is a status (Configured false), not an error; an entry point that
// cannot be asked is an error.
func loadStatus() (tui.Status, error) {
	c, err := loadConfig()
	if err != nil {
		if strings.Contains(err.Error(), "is not set up") {
			return withSetup(tui.Status{Message: err.Error(), Sandboxes: []tui.Sandbox{}}), nil
		}
		return tui.Status{}, err
	}
	out, err := entryOutput(c, "ls", "--json")
	if err != nil {
		return tui.Status{}, err
	}
	var list []struct {
		Name         string `json:"name"`
		ID           string `json:"id"`
		State        string `json:"state"`
		Reason       string `json:"reason"`
		Size         string `json:"size"`
		URL          string `json:"https_url"`
		Confidential *bool  `json:"confidential"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return tui.Status{}, fmt.Errorf("ls --json: %w", err)
	}
	pins, err := sbxapi.LoadPins(sbxapi.DefaultPinFile())
	if err != nil {
		return tui.Status{}, err
	}
	owner, err := ownerState()
	if err != nil {
		return tui.Status{}, err
	}
	st := tui.Status{Configured: true, Entry: c.Entry, Sandboxes: []tui.Sandbox{}}
	for _, v := range list {
		s := tui.Sandbox{Name: v.Name, ID: v.ID, State: v.State, Reason: v.Reason, Size: v.Size, URL: v.URL,
			WaitingForKey: v.State == stateWaitingForKey, NotConfidential: v.Confidential != nil && !*v.Confidential}
		// A record vouches for this sandbox only if it is of this ID: a
		// name can be given again after a sandbox is gone.
		seen := func(t time.Time) {
			s.VerifiedHostKey = true
			if !t.IsZero() && (s.LastVerified == nil || t.After(*s.LastVerified)) {
				s.LastVerified = &t
			}
		}
		if p, ok := pins.Sandboxes[v.Name]; ok && p.HostKey != "" && p.ID == v.ID {
			seen(p.Verified)
		}
		owner := owner
		if d := keyDirOf(v.Name, v.ID); d != "" {
			if st, err := ownerkey.OpenState(filepath.Join(d, "sandboxes.json"), filepath.Join(d, "known_hosts")); err == nil {
				owner = st
			}
		}
		if r := owner.ByName(v.Name); r != nil && r.ID == v.ID && r.SSHHostKey != "" && r.Policy != "" {
			seen(r.Updated)
		}
		switch {
		case s.WaitingForKey:
			s.Next = tui.JoinLine([]string{prog, "unlock", s.Name})
		case s.State == "running" && !s.VerifiedHostKey && !s.NotConfidential:
			s.Next = verifyLine(s.Name)
		}
		st.Sandboxes = append(st.Sandboxes, s)
	}
	return withSetup(st), nil
}

func verifyLine(name string) string {
	verify := []string{prog, "verify", name}
	d := keyDirOf(name, "")
	if d == "" {
		d = keycmd.DefaultDir()
	}
	if _, err := os.Stat(ownerkey.KeyFileIn(d)); err == nil {
		verify = append(verify, "-owner")
	}
	return tui.JoinLine(verify)
}

func withSetup(st tui.Status) tui.Status {
	cfg, c := checkConfig()
	key, keyOK := checkSSHKey(c)
	entry := check{"entry", "ok", c.Entry + " answered with the pinned host key", ""}
	if !st.Configured {
		chs, _, _ := checkEntry(c, keyOK, false)
		entry = chs[0]
	}
	pol := checkPolicies()
	st.Setup = []tui.Step{}
	for _, ch := range []check{cfg, key, entry, pol, checkOwnerKey(keycmd.DefaultDir())} {
		next := ""
		if ch.Status != "ok" {
			next = fixCommand(ch.Fix)
		}
		st.Setup = append(st.Setup, tui.Step{Name: ch.Name, Status: ch.Status, Message: ch.Message, Next: next})
		if st.Next == "" {
			st.Next = next
		}
	}
	for _, s := range st.Sandboxes {
		if st.Next == "" && s.WaitingForKey {
			st.Next = s.Next
		}
	}
	for _, s := range st.Sandboxes {
		if st.Next == "" {
			st.Next = s.Next
		}
	}
	return st
}
