package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/passsource"
)

const (
	keepEvery   = 30 * time.Second
	keepLongest = time.Hour // between tries in the end; running this long, a sandbox's earlier tries are forgotten
	keepRefused = 3         // refusals in a row, then it is the owner's
	keepADay    = 24        // starts of one sandbox in 24 hours: the platform says why it stopped, and its owner pays
)

type kept struct {
	id         string
	busy       bool
	wasRunning bool
	upSince    time.Time
	owed       bool // the platform stopped it, and it has not run since
	tries      int
	refused    int
	tried      time.Time
	after      time.Time   // no try before
	ran        []time.Time // the starts that worked, of the last 24 hours
	toldOf     string
	held       string // what its owner has to decide; cleared when it runs
}

type keptView struct {
	Name       string `json:"name"`
	ID         string `json:"id"`
	State      string `json:"state"`
	StoppedFor string `json:"stopped_for"`
}

// see takes what the platform says of a sandbox and returns the command to run for it, "" for none.
func (k *kept) see(state, stoppedFor string, now time.Time) string {
	if k.busy {
		return ""
	}
	do := ""
	switch state {
	case "running":
		if k.upSince.IsZero() {
			k.upSince = now
		}
		if now.Sub(k.upSince) >= keepLongest {
			k.tries = 0
		}
		k.wasRunning, k.owed, k.refused, k.held = true, false, 0, ""
		return ""
	case stateWaitingForKey:
		do = "unlock"
	case "stopped", "failed":
		switch stoppedFor {
		case "platform", "host_failed", "nobody_unlocked":
			k.owed = true
		case "moved":
			k.owed = k.owed || k.wasRunning
		default:
			// a start that failed leaves its own reason in place of the platform's
			if state == "stopped" {
				k.owed, k.wasRunning = false, false
			}
		}
		if k.owed {
			do = "start"
		}
	}
	k.upSince = time.Time{}
	k.ran = slices.DeleteFunc(k.ran, func(t time.Time) bool { return now.Sub(t) >= 24*time.Hour })
	if do == "" || k.held != "" || now.Before(k.after) || len(k.ran) >= keepADay {
		return ""
	}
	k.tried = now
	k.tries++
	k.after = now.Add(min(keepEvery<<min(k.tries, 10), keepLongest))
	return do
}

// leaves says, once for each stop, that see leaves it to its owner.
func (k *kept) leaves(state string) bool {
	was := k.toldOf
	k.toldOf = ""
	if state != "stopped" && state != "failed" || k.owed || k.held != "" {
		return false
	}
	k.toldOf = state
	return was == ""
}

// ended takes the exit status of the command see gave.
func (k *kept) ended(code int, said string) {
	k.busy = false
	switch code {
	case 0:
		k.owed, k.refused, k.ran = false, 0, append(k.ran, k.tried)
	case clierr.Transport:
	default:
		k.refused++
	}
	if code == clierr.NeedsOwner || k.refused >= keepRefused {
		k.held = said + " "
	}
}

func keepCmd(args []string) int {
	fs := cmdFlags("keep")
	dir := fs.String("dir", keycmd.DefaultDir(), "where the key file is")
	names, _, err := parseAround(fs, args[1:])
	if err != nil {
		return flagError(err)
	}
	if len(names) == 0 {
		return fail(clierr.Usage, "usage: %s keep NAME... [-dir DIR] [-i KEYFILE]", prog)
	}
	c, code := sandboxConfig(names[0], args)
	if c == nil {
		return code
	}
	if err := nobodyTypes(*dir); err != nil {
		return failNext(clierr.NeedsOwner, prog+" key passphrase", "%v", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	flags := []string{"-dir", *dir}
	if i := fs.Lookup("i").Value.String(); i != "" {
		flags = append(flags, "-i", i)
	}
	say := func(format string, a ...any) {
		fmt.Printf("%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, a...))
	}
	all := map[string]*kept{}
	list := func() (map[string]keptView, error) {
		out, err := entryOutput(c, "ls", "--json")
		if err != nil {
			return nil, err
		}
		var vs []keptView
		if err := json.Unmarshal(out, &vs); err != nil {
			return nil, err
		}
		byID := map[string]keptView{}
		for _, v := range vs {
			byID[v.ID] = v
		}
		return byID, nil
	}
	now, err := list()
	if err != nil {
		return fail(clierr.Transport, "%v", err)
	}
	for _, n := range names {
		for id, v := range now {
			if v.Name == n {
				all[id] = &kept{id: id}
			}
		}
	}
	if len(all) != len(names) {
		return fail(clierr.Usage, "not all of %s are sandboxes of yours: %s ls lists them", strings.Join(names, ", "), prog)
	}
	say("keeping %s; ctrl-c ends it", strings.Join(names, ", "))
	type ended struct {
		k    *kept
		name string
		code int
		said string
	}
	done := make(chan ended)
	lost := false
	for {
		for id, k := range all {
			v, there := now[id]
			if !there {
				say("%s is gone from your account: no longer kept", id)
				delete(all, id)
				continue
			}
			do := k.see(v.State, v.StoppedFor, time.Now())
			if do == "" {
				if !k.busy && k.leaves(v.State) {
					say("%s is %s, and not by the platform: left alone until it runs again", v.Name, v.State)
				}
				continue
			}
			k.busy = true
			say("%s is %s: %s %s", v.Name, v.State, prog, do)
			go func() {
				cmd := exec.Command(self, append([]string{do, v.Name}, flags...)...)
				b, err := cmd.CombinedOutput()
				code := 0
				if ee := (*exec.ExitError)(nil); errors.As(err, &ee) {
					code = ee.ExitCode()
				} else if err != nil {
					code, b = clierr.Failed, []byte(err.Error())
				}
				done <- ended{k, v.Name, code, strings.TrimSpace(string(b))}
			}()
		}
		if len(all) == 0 {
			return fail(clierr.Failed, "nothing left to keep")
		}
		tick := time.After(keepEvery)
		for waiting := true; waiting; {
			select {
			case e := <-done:
				e.k.ended(e.code, e.said)
				switch {
				case e.code == 0:
					say("%s runs again", e.name)
				case e.k.held != "":
					say("%s needs you, and is left alone until it runs again:\n%s", e.name, e.said)
				default:
					say("%s did not start; next try in %s:\n%s", e.name, time.Until(e.k.after).Round(time.Second), e.said)
				}
			case <-tick:
				waiting = false
			}
		}
		next, err := list()
		if err != nil {
			if !lost {
				say("the platform does not answer, still trying: %v", err)
			}
			lost = true
			continue
		}
		if lost {
			say("the platform answers again")
		}
		now, lost = next, false
	}
}

func nobodyTypes(dir string) error {
	pass, given, err := ownerkey.GivenPassphrase("")
	if !given {
		var s passsource.Source
		if s, _, err = passsource.Load(dir); err == nil {
			if s.From == passsource.Typed || s.From == passsource.FIDO2 {
				return fmt.Errorf("keep works while you are away, so nobody can type a passphrase or touch a security key: choose a place that needs neither")
			}
			pass, err = s.Read(false, ownerkey.RunPassphraseCmd)
		}
	}
	defer clear(pass)
	if err != nil {
		return err
	}
	m, err := ownerkey.LoadKeyFile(ownerkey.KeyFileIn(dir), pass)
	if err != nil {
		return err
	}
	m.Wipe()
	return nil
}
