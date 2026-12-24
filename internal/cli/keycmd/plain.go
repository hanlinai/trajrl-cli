package keycmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/userverify"
)

const NotConfidential = "Not confidential: the machine's provider can see your data. Your data lives only on this machine."

func (v *sandboxView) plain() bool   { return v.Confidential != nil && !*v.Confidential }
func gpuNew(entryArgs []string) bool { return slices.Contains(entryArgs, "--gpu-confirmed") }
func plainRefused(o *opts, entryArgs []string) string {
	ref, _, _ := imageFromEntryArgs(entryArgs)
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"-prompt", o.prompt.given()}, {"-setup-script", o.setupScript != ""}, {"-env", len(o.env) > 0},
		{"-image", o.image != "" || ref != ""}, {"-registry-auth", o.registryAuth != ""}, {"-authorized-keys", o.authorizedKeys != ""},
	} {
		if f.set {
			return f.name
		}
	}
	return ""
}

func plainEntry(o *opts) (*ssh.Client, error) {
	if o.entry == "" {
		return nil, errors.New("-entry and -entry-key are required")
	}
	id, err := userverify.LoadIdentity(o.keyFile)
	if err != nil {
		return nil, err
	}
	entry, err := userverify.DialEntry(o.entry, o.entryKey, id.Auth)
	if err != nil {
		return nil, clierr.With(clierr.Transport, err)
	}
	return entry, nil
}
func newGPU(o *opts, name string, entryArgs []string) error {
	if f := plainRefused(o, entryArgs); f != "" {
		return clierr.With(clierr.Usage, fmt.Errorf("%s is not taken for a GPU machine: it boots without its owner, from the platform's GPU image, with your account's SSH keys (%s ssh-key list); give it without %s, then log in (%s ssh %s) and set it up there", f, ownerkey.Tool, f, ownerkey.Tool, name))
	}
	entry, err := plainEntry(o)
	if err != nil {
		return err
	}
	defer entry.Close()
	out, err := ownerkey.RunEntry(entry, append([]string{"new", name}, entryArgs...))
	if out = withoutOwnUnlock(out, name); out != "" {
		fmt.Fprintln(os.Stderr, out)
	}
	if m := sandboxLimitRe.FindStringSubmatch(fmt.Sprint(err)); m != nil {
		rm := ownerkey.Command("rm NAME")
		return &nextErr{fmt.Errorf("sandbox limit reached: %s of %s, stopped ones included: remove one (%s)", m[1], m[2], rm), rm}
	}
	if err != nil {
		return err
	}
	v, err := showSandbox(linked(entry), name)
	if err != nil {
		wait := ownerkey.Command("wait " + name)
		return &nextErr{fmt.Errorf("%s was made, but its state could not be read: %w; %s", name, err, wait), wait}
	}
	if !v.plain() {
		unlock := ownerkey.Command("unlock " + name + " -first-boot")
		return &nextErr{fmt.Errorf("%s was made in a TD, and its first boot waits for its owner's key: %s", name, unlock), unlock}
	}
	if noWait(entryArgs) {
		plainDone(name, v, false)
		return nil
	}
	return plainUp(entry, name, o.wait)
}
func plainBoot(o *opts, cmd, name string) error {
	entry, err := plainEntry(o)
	if err != nil {
		return err
	}
	defer entry.Close()
	if cmd == "unlock" {
		fmt.Printf("%s is a non-confidential GPU sandbox: there is nothing to unlock. The platform boots it without your key; start and stop need none.\n%s\n", name, NotConfidential)
		if asJSON {
			v, _ := showSandbox(linked(entry), name)
			plainJSON(name, v)
		}
		return nil
	}
	if options.Restart {
		fmt.Fprintf(os.Stderr, "Stopping %s...\n", name)
		_, err := ownerkey.RunEntry(entry, []string{"stop", "--to-restart", name})
		if err != nil && strings.Contains(err.Error(), "flag provided but not defined: -to-restart") {
			_, err = ownerkey.RunEntry(entry, []string{"stop", name})
		}
		if err != nil {
			return err
		}
	}
	if v, err := showSandbox(linked(entry), name); err == nil && v.State == "running" && !options.Restart {
		plainDone(name, v, true)
		return nil
	}
	if out, err := ownerkey.RunEntry(entry, []string{"start", name}); err != nil {
		return err
	} else if out != "" {
		fmt.Fprintln(os.Stderr, out)
	}
	return plainUp(entry, name, o.wait)
}
func plainUp(entry *ssh.Client, name string, wait time.Duration) error {
	v, err := awaitState(entry, name, wait, os.Stderr)
	if err != nil {
		return err
	}
	plainDone(name, v, true)
	return nil
}

func plainDone(name string, v *sandboxView, running bool) {
	if running {
		fmt.Printf("%s is running.\n", name)
	} else {
		fmt.Printf("%s was made; it is %s (%s shows when it runs).\n", name, v.State, ownerkey.Command("wait "+name))
	}
	fmt.Printf("  %s\n  Log in (its SSH host key is taken at the first login):\n    %s\n", NotConfidential, ownerkey.Command("ssh "+name))
	if asJSON {
		plainJSON(name, v)
	}
}

func plainJSON(name string, v *sandboxView) {
	var state *string
	if v != nil && v.State != "" {
		state = &v.State
	}
	writeBootJSON(jsonOut, bootResultOf(name, state, nil, ""))
}
func awaitState(entry *ssh.Client, name string, wait time.Duration, errw io.Writer) (*sandboxView, error) {
	fmt.Fprintf(errw, "Waiting for %s to run (up to %v)...\n", name, wait)
	began := time.Now()
	state := "unknown"
	for end := began.Add(wait); ; {
		v, err := showSandbox(linked(entry), name)
		if err == nil {
			state = v.State
			switch v.State {
			case "running":
				fmt.Fprintf(errw, "%s runs now (after %v).\n", name, time.Since(began).Round(time.Second))
				return v, nil
			case "starting", "creating", "":
			default:
				return v, fmt.Errorf("%s is %s: %s", name, v.State, v.Reason)
			}
		}
		if time.Now().After(end) {
			next := ownerkey.Command("wait " + name)
			return nil, &nextErr{fmt.Errorf("%s did not run within %v (it is %s): %s", name, wait, state, next), next}
		}
		time.Sleep(2 * time.Second)
	}
}
