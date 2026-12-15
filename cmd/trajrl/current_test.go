//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func TestNewName(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		n := newName()
		if !regexp.MustCompile(`^box-[0-9a-f]{6}$`).MatchString(n) || seen[n] {
			t.Fatalf("name %q (seen %v)", n, seen[n])
		}
		seen[n] = true
	}
}

func TestNewWithoutName(t *testing.T) {
	e := newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
		f := strings.Fields(cmd)
		switch {
		case f[0] == "new":
			fmt.Fprintln(out, f[1]+": created")
		case f[0] == "show":
			fmt.Fprintln(out, `{"name":"`+f[1]+`","id":"`+idA+`","state":"waiting for its owner's key"}`)
		default:
			fmt.Fprintln(errw, "no TD waiting")
			return 1
		}
		return 0
	})
	h := newHome(t, e)
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, h, "a passphrase of length"))
	out, errs, code := trajrl(t, "", "new", "--json")
	execs, _ := e.seen()
	if code != 1 || out != "" || len(execs) == 0 || !regexp.MustCompile(`^new box-[0-9a-f]{6}$`).MatchString(withoutRequestID(execs[0])) || !strings.Contains(lastLine(errs), `"code":1`) {
		t.Fatalf("new --json without NAME: %d %q %q, entry asked %q", code, out, errs, execs)
	}
	if c := current(); c != "" {
		t.Fatalf("a failed new became current: %q", c)
	}
}

func inSession(t *testing.T, own bool, args ...string) (string, string, int) {
	t.Helper()
	if !own {
		return trajrl(t, "", args...)
	}
	self, _ := os.Executable()
	cmd := &exec.Cmd{Path: self, Args: append([]string{"trajrl"}, args...), Env: append(os.Environ(), "TRAJRL_TEST_MAIN=1"),
		SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return out.String(), errb.String(), code
}

func TestCurrentSandbox(t *testing.T) {
	e := newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
		if cmd == "ls --json" {
			fmt.Fprintln(out, `[{"name":"duck"},{"name":"web"}]`)
			return 0
		}
		fmt.Fprintf(errw, "%s: which sandbox?\n", cmd)
		return 2
	})
	h := newHome(t, e)
	fakeSSH(t)
	api := []string{"-i", h.keyFile}
	local := filepath.Join(h.dir, "f")
	os.WriteFile(local, []byte("four"), 0o644)
	remote := filepath.Join(h.dir, "r")
	const using = "using duck (current in this shell)\n"
	const none = "trajrl: no sandbox named and none current in this shell: give its name (yours: duck, web)\n"

	if _, errs, code := trajrl(t, "", append(append([]string{"exec"}, api...), "--", "true")...); code != 2 || errs != none {
		t.Fatalf("exec, none current: %d %q", code, errs)
	}
	setCurrent("duck")
	if _, errs, code := trajrl(t, "", "ssh"); code != 255 || !strings.HasPrefix(errs, using) || !strings.Contains(errs, "no host key of duck") {
		t.Fatalf("ssh, current: %d %q", code, errs)
	}
	putRecord(t, ownerkey.Record{ID: idB, Name: "duck", SSHHostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", Policy: "img"})

	if _, errs, code := trajrl(t, "", append(append([]string{"exec"}, api...), "--", "sh", "-c", "exit 7")...); code != 7 || !strings.HasPrefix(errs, using) {
		t.Fatalf("exec, current: %d %q", code, errs)
	}
	if _, errs, code := trajrl(t, "", append(append([]string{"exec"}, api...), "web", "--", "sh", "-c", "exit 7")...); code != 7 || strings.Contains(errs, "using") {
		t.Fatalf("exec web: %d %q", code, errs)
	}
	if out, errs, code := trajrl(t, "", append(append([]string{"cp"}, api...), "--json", local, ":"+remote)...); code != 0 || !strings.HasPrefix(errs, using) || !strings.Contains(errs, "-> duck:"+remote) || out != `{"direction":"in","path":"`+remote+`","bytes":4}`+"\n" {
		t.Fatalf("cp to :/PATH: %d %q %q", code, out, errs)
	}
	if _, errs, code := trajrl(t, "", append(append([]string{"cp"}, api...), "web:"+remote, local)...); code != 0 || strings.Contains(errs, "using") || !strings.Contains(errs, "web:"+remote+" ->") {
		t.Fatalf("cp from web: %d %q", code, errs)
	}

	if _, errs, code := inSession(t, true, append(append([]string{"exec"}, api...), "--json", "--", "true")...); code != 2 ||
		errs != `{"error":"no sandbox named and none current in this shell: give its name (yours: duck, web)","code":2,"next":"trajrl ls"}`+"\n" {
		t.Fatalf("exec in another session: %d %q", code, errs)
	}
	if _, errs, code := inSession(t, true, "ssh"); code != 2 || errs != none {
		t.Fatalf("ssh in another session: %d %q", code, errs)
	}

	for _, args := range [][]string{{"rm"}, {"stop"}, {"restart"}, {"start"}, {"unlock"}, {"verify"}, {"rename"}} {
		if _, errs, code := trajrl(t, "", args...); code == 0 || strings.Contains(errs, "duck") {
			t.Errorf("%s without NAME: %d %q", args[0], code, errs)
		}
	}
	execs, _ := e.seen()
	if strings.Join(execs, ",") != "ls --json,show duck --json,ls --json,ls --json,rm,stop" {
		t.Errorf("the entry point was asked %q", execs)
	}

	f, _ := currentFile()
	b, _ := os.ReadFile(f)
	os.WriteFile(f, append([]byte("another boot "), b...), 0o600)
	if c := current(); c != "" {
		t.Fatalf("current from another boot: %q", c)
	}
}
