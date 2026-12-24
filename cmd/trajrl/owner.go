package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/sbxapi"
	"github.com/hanlinai/trajrl-cli/internal/sshsetup"
)

// ownerState is the record of sbxkey's own directory (keycmd), where it
// is; a missing one is empty.
func ownerState() (*ownerkey.State, error) {
	d := keycmd.DefaultDir()
	return ownerkey.OpenState(filepath.Join(d, "sandboxes.json"), filepath.Join(d, "known_hosts"))
}

// verifiedHostKey is the SSH host key of the sandbox name that a check on
// this machine vouched for: sbxverify's record, or the owner's record of
// the first boot it unlocked after verifying the TD's quote. A record
// without a policy (a rehearsal's, with no quote) vouches for nothing.
func verifiedHostKey(name string) (string, error) {
	if ps, err := sbxapi.LoadPins(sbxapi.DefaultPinFile()); err == nil {
		if p, ok := ps.Sandboxes[name]; ok && p.HostKey != "" {
			return p.HostKey, nil
		}
	}
	st, err := ownerState()
	if err != nil {
		return "", err
	}
	if r := st.ByName(name); r != nil && r.SSHHostKey != "" && r.Policy != "" {
		return r.SSHHostKey, nil
	}
	return "", fmt.Errorf("no host key of %s was verified on this machine: run %s first", name, verifyLine(name))
}

var errNoQuote = errors.New("they are not available for a sandbox that gives no quote")

func noQuote(name string) error {
	return fmt.Errorf("your record of %s was made without a quote (a rehearsal): exec, cp and share ssh need a host key a TD's quote attested, and %s gave no quote (an emulated sandbox, as on stage, has none to give), so %s verify cannot record one: %w", name, name, prog, errNoQuote)
}

// rehearsalHostKey is set only in a binary built with the tag "rehearsal"
// (rehearsal.go): a host key of name that nothing attested, where no
// verified one is on record, or "".
var rehearsalHostKey func(name string) string

// sshCmd is "ssh NAME [-- ARGS...]": the system's ssh to root@NAME.DOMAIN
// through the entry point (by trajrl proxy, as in the lines setup
// installed), accepting only the host key verified here, or for a
// colleague's sandbox shared with you (NAME-OWNER), the one its owner gave
// you (known-hosts --import, shared.go).
func sshCmd(args []string) int {
	name, rest := "", args[1:]
	if len(rest) > 0 && rest[0] != "--" {
		if strings.HasPrefix(rest[0], "-") {
			return fail(2, "usage: %s ssh [NAME] [-- ARGS...]", prog)
		}
		name, rest = rest[0], rest[1:]
	}
	if len(rest) > 0 {
		if rest[0] != "--" {
			return fail(2, "usage: %s ssh [NAME] [-- ARGS...]", prog)
		}
		rest = rest[1:]
	}
	if name == "" {
		name = currentOrExit()
	}
	if !ownerkey.ValidName(name) {
		return fail(2, "%q is not a sandbox name", name)
	}
	c, err := loadConfig()
	if err != nil {
		return fail(255, "%v", err)
	}
	if err := needAccessKey(c, []string{"ssh"}); err != nil {
		return fail(255, "%v", err)
	}
	code, err := sandboxSSH(c, name, nil, rest, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		return fail(255, "%v", err)
	}
	return code
}

// sandboxSSH runs the system's ssh to root@NAME.DOMAIN with the remote
// command remote (none: a login), the ssh options opts first, accepting
// only the host key verified here (or a shared sandbox's, given by its
// owner). An error: ssh was not run, or could not be; otherwise ssh's exit
// status.
func sandboxSSH(c *config, name string, opts, remote []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return sandboxSSHContext(context.Background(), c, name, nil, opts, remote, stdin, stdout, stderr)
}

// sandboxSSHContext is sandboxSSH whose ssh is killed when ctx is done.
func sandboxSSHContext(ctx context.Context, c *config, name string, mux *string, opts, remote []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	argv, host, key, done, err := sandboxArgv(c, name)
	if err != nil {
		return 0, err
	}
	defer done()
	if mux != nil {
		if *mux = muxPath(host, key); *mux != "" {
			shared, ok := startShared(ctx, *mux, argv)
			if !ok {
				return 255, nil
			}
			if shared {
				code, stalled, err := joinedSSH(ctx, *mux, slices.Concat(opts, argv, remote), sshLog(opts), stdin, stdout, stderr)
				if !stalled {
					return code, err
				}
				opts = slices.Concat(opts, []string{"-o", "ControlMaster=no", "-o", "ControlPath=none"})
			}
			*mux = ""
		}
	}
	cmd := exec.CommandContext(ctx, "ssh", slices.Concat(opts, argv, remote)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), nil
		}
		return 0, err
	}
	return 0, nil
}

func sandboxArgv(c *config, name string) (argv []string, host, key string, done func(), err error) {
	if c.Domain == "" {
		return nil, "", "", nil, fmt.Errorf("the entry point named no domain for sandbox names: run %s setup", prog)
	}
	key, err = verifiedHostKey(name)
	if err != nil {
		if k, ok := sharedHostKey(c, name); ok {
			fmt.Fprintf(os.Stderr, "%s: %s is a sandbox shared with you: its host key is the one its owner gave you (%s), not one verified on this machine\n", prog, name, sharedHostsPath())
			key, err = k, nil
		}
	}
	if err != nil && rehearsalHostKey != nil {
		// Only a binary built with the tag "rehearsal" gets here.
		if k := rehearsalHostKey(name); k != "" {
			key, err = k, nil
		}
	}
	known, strict := "", "yes"
	done = func() {}
	if err != nil {
		v, serr := showView(c, name)
		if serr != nil && strings.HasSuffix(serr.Error(), ": not found") {
			return nil, "", "", nil, fmt.Errorf("you have no sandbox named %s: %s ls lists yours", name, prog)
		}
		if serr != nil {
			return nil, "", "", nil, err
		}
		plain, perr := v.plain()
		if perr != nil {
			return nil, "", "", nil, perr
		}
		if !plain {
			return nil, "", "", nil, err
		}
		if known, err = plainKnownHosts(v.ID); err != nil {
			return nil, "", "", nil, err
		}
		strict, key = "accept-new", v.ID
		if _, err := os.Stat(known); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %s is a non-confidential GPU sandbox: its SSH host key is taken at this first login, not verified, and kept in %s\n", prog, name, known)
		}
	}
	host = name + "." + c.Domain
	if known == "" {
		line, err := ownerkey.KnownHostsLine([]string{host}, key)
		if err != nil {
			return nil, "", "", nil, err
		}
		f, err := os.CreateTemp("", "trajrl-known-hosts-")
		if err != nil {
			return nil, "", "", nil, err
		}
		if _, err := f.WriteString(line + "\n"); err != nil {
			f.Close()
			os.Remove(f.Name())
			return nil, "", "", nil, err
		}
		f.Close()
		known = f.Name()
		done = func() { os.Remove(f.Name()) }
	}
	// The key trajrl setup saved (-i, or the one it found): ssh would
	// otherwise offer only its own defaults, which are another key when
	// setup was given one, and the sandbox would refuse the login. Without
	// a saved key (an SSH agent's), ssh picks as before.
	if c.Identity != "" {
		argv = append(argv, "-i", c.Identity)
	}
	argv = append(argv, "-o", `UserKnownHostsFile="`+filepath.ToSlash(known)+`"`, "-o", "StrictHostKeyChecking="+strict)
	// Through this trajrl (trajrl proxy), whatever ssh's files say: an
	// older setup's ProxyJump lines, or none, do not stand in the way.
	if p, err := sshsetup.ProxyProgram(selfPath(), runtime.GOOS); err == nil {
		argv = append(argv, "-o", "ProxyCommand="+p+" proxy %h %p")
	}
	argv = append(argv, "root@"+host)
	return argv, host, key, done, nil
}

// renameCmd is "rename OLD NEW". If the platform's NEW is the sandbox your
// record has as OLD (renamed at the platform already, say on the website),
// only your record follows; otherwise the platform renames it first.
func renameCmd(args []string) int {
	fs := flag.NewFlagSet(prog+" rename", flag.ContinueOnError)
	fs.String("domain", "", "the platform's domain for sandbox names (default: asked of the entry point, and remembered)")
	fs.String("ssh-known-hosts", "", "the file your ssh reads your sandboxes' host keys from; 'none': write none")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		return fail(2, "usage: %s rename [-domain D] [-ssh-known-hosts PATH] OLD NEW", prog)
	}
	old, name := fs.Arg(0), fs.Arg(1)
	key := []string{"rename"}
	fs.Visit(func(f *flag.Flag) { key = append(key, "-"+f.Name, f.Value.String()) })
	key = append(key, old, name)
	c, err := loadConfig()
	if err != nil {
		return fail(255, "%v", err)
	}
	st, err := ownerState()
	if err != nil {
		return fail(1, "%v", err)
	}
	r := st.ByName(old)
	rec := recordedID(old)
	done := false
	if rec != "" {
		if out, err := entryOutput(c, "show", name, "--json"); err == nil {
			var v struct {
				ID string `json:"id"`
			}
			done = json.Unmarshal(out, &v) == nil && v.ID == rec
		}
	}
	if !done {
		if code := forward(c, []string{"rename", old, name}, os.Stdin, os.Stdout, os.Stderr); code != 0 {
			return code
		}
	}
	if rec != "" {
		movePins(rec, name)
	}
	if r == nil {
		return 0
	}
	keycmd.MainWith(key, keyOptions(c, false))
	return 0
}

func movePins(id, name string) {
	path := sbxapi.DefaultPinFile()
	ps, err := sbxapi.LoadPins(path)
	if err != nil {
		return
	}
	for k, p := range ps.Sandboxes {
		if p.ID == id && k != name {
			p.Name = name
			if err := sbxapi.RecordPin(path, p); err != nil {
				fmt.Fprintf(os.Stderr, "%s: note: %s's pin in %s could not be moved to %s: %v\n", prog, id, path, name, err)
			}
			return
		}
	}
}

func rmCmd(args []string) int {
	c, err := loadConfig()
	if err != nil {
		return fail(255, "%v", err)
	}
	name, id := "", ""
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") {
			name = a
			break
		}
	}
	known := onRecord(name)
	rec := ""
	if known {
		rec = recordedID(name)
		if out, err := entryOutput(c, "show", name, "--json"); err == nil {
			var v struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(out, &v) == nil {
				id = v.ID
			}
		}
	}
	if rec != "" && id != rec {
		if all, ok := listed(c); ok {
			switch now := all[name]; {
			case now == rec:
				id = rec
			case now != "":
				if other := holder(all, rec); other != "" {
					return fail(1, "%s is now another sandbox (%s); the one this machine knows by that name (%s) is %s now: nothing was removed; run trajrl rename %s %s to follow that rename here, then rm %s removes %s", name, now, rec, other, name, other, name, now)
				}
				forgetRemoved(c, name, rec)
				return fail(1, "%s is now another sandbox (%s), not the one this machine knows by that name (%s): nothing was removed; run rm again to remove %s", name, now, rec, now)
			case !holds(all, rec):
				removedAlready(name)
				forgetRemoved(c, name, rec)
				return 0
			}
		}
	}
	code := forward(c, args, os.Stdin, os.Stdout, os.Stderr)
	if code == 0 {
		forgetRequest(name)
	}
	if code != 0 {
		want := id
		if want == "" {
			want = rec
		}
		if want == "" {
			return code
		}
		if all, ok := listed(c); !ok || holds(all, want) {
			return code
		}
		removedAlready(name)
		forgetRemoved(c, name, want)
		return 0
	}
	if !known {
		return code
	}
	if id == "" {
		id = rec
	}
	if id == "" {
		fmt.Fprintf(os.Stderr, "%s: note: %s is removed, but this machine's records of it could not be found by its name and stay in %s and %s\n", prog, name, keycmd.DefaultDir(), sbxapi.DefaultPinFile())
		return code
	}
	forgetRemoved(c, name, id)
	return code
}

func listed(c *config) (map[string]string, bool) {
	out, err := entryOutput(c, "ls", "--json")
	if err != nil {
		return nil, false
	}
	var vs []struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if json.Unmarshal(out, &vs) != nil {
		return nil, false
	}
	all := map[string]string{}
	for _, v := range vs {
		all[v.Name] = v.ID
	}
	return all, true
}

func holds(all map[string]string, id string) bool {
	return holder(all, id) != ""
}

func holder(all map[string]string, id string) string {
	for n, x := range all {
		if x == id {
			return n
		}
	}
	return ""
}

func forgetRequest(name string) {
	st, err := ownerState()
	if err == nil {
		err = st.DoneRequest(name)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "%s: note: %s's request id could not be dropped from this machine's records: %v\n", prog, name, err)
	}
}

func removedAlready(name string) {
	forgetRequest(name)
	if jsonMode {
		json.NewEncoder(os.Stdout).Encode(map[string]string{"removed": name})
		return
	}
	fmt.Printf("%s removed\n", name)
}

func recordedID(name string) string {
	if st, err := ownerState(); err == nil {
		if r := st.ByName(name); r != nil && r.ID != "" {
			return r.ID
		}
	}
	ps, err := sbxapi.LoadPins(sbxapi.DefaultPinFile())
	if err != nil {
		return ""
	}
	for k, p := range ps.Sandboxes {
		if (k == name || p.Name == name) && p.ID != "" {
			return p.ID
		}
	}
	return ""
}

func onRecord(name string) bool {
	if !ownerkey.ValidName(name) {
		return false
	}
	if st, err := ownerState(); err == nil && st.ByName(name) != nil {
		return true
	}
	ps, err := sbxapi.LoadPins(sbxapi.DefaultPinFile())
	if err != nil {
		return false
	}
	for k, p := range ps.Sandboxes {
		if k == name || p.Name == name {
			return true
		}
	}
	return false
}

func forgetRemoved(c *config, name, id string) {
	files, err := forgetOwnerRecord(c, id)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: note: your record of %s (%s) could not all be dropped: %v\n", prog, name, id, err)
	}
	pins := sbxapi.DefaultPinFile()
	if gone, err := sbxapi.ForgetPins(pins, id); err != nil {
		fmt.Fprintf(os.Stderr, "%s: note: %s's pin in %s could not be dropped: %v\n", prog, name, pins, err)
	} else if len(gone) > 0 {
		files = append(files, pins)
	}
	if len(files) > 0 && !jsonMode {
		fmt.Printf("%s (%s) is gone from this machine's records too: %s\n", name, id, strings.Join(files, ", "))
	}
}

func forgetOwnerRecord(c *config, id string) ([]string, error) {
	st, err := ownerState()
	if err != nil {
		return nil, err
	}
	domain := st.Domain()
	if domain == "" {
		domain = c.Domain
	}
	r, err := st.Forget(id, domain)
	if r == nil || err != nil {
		return nil, err
	}
	d := keycmd.DefaultDir()
	files := []string{filepath.Join(d, "sandboxes.json"), filepath.Join(d, "known_hosts")}
	home, err := os.UserHomeDir()
	if err != nil {
		return files, nil
	}
	mirror := filepath.Join(home, ".ssh", "sbx_known_hosts")
	if _, err := os.Stat(mirror); err != nil {
		return files, nil
	}
	if _, err := st.WriteSSHMirror(mirror, domain); err != nil {
		return files, err
	}
	return append(files, mirror), nil
}
