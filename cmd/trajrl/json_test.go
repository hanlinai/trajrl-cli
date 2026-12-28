package main

// The machine interface (docs/cli.md, "For programs"): --json shapes, the
// exit statuses, a passphrase never asked for without a terminal, and
// several commands typed on one line refused before they reach the entry
// point.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/sbxapi"
)

// lastLine is the last line of s.
func lastLine(s string) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return l[len(l)-1]
}

// Task 0: "trajrl ls / trajrl whoami / trajrl doctor" is refused here,
// exit 2, and nothing reaches the entry point; the same words where a
// command takes them (a comment's text, a sandbox named trajrl) go on.
func TestSeveralCommandsOnOneLine(t *testing.T) {
	e := newFakeEntry(t, func(cmd string, _ io.Reader, out, _ io.Writer) int {
		fmt.Fprintln(out, "ran: "+cmd)
		return 0
	})
	newHome(t, e)
	for _, args := range [][]string{
		{"ls", "/", "trajrl", "whoami", "/", "trajrl", "doctor"},
		{"ls", ";", "whoami"},
		{"ls", "&&", "whoami"},
		{"ls", "|", "whoami"},
		{"ls", "trajrl", "whoami"},
		{"show", "web", "/", "trajrl", "ls"},
		{"comment", "web", "a", "note", "/", "trajrl", "ls"},
		{"tag", "web", "x", ";", "trajrl", "whoami"},
	} {
		_, errs, code := trajrl(t, "", args...)
		want := fmt.Sprintf("trajrl: this looks like several commands on one line (%q); run them one per line, e.g. trajrl ls, then trajrl whoami\n", strings.Join(args, " "))
		if code != 2 || errs != want {
			t.Errorf("trajrl %q: %d %q, want 2 %q", args, code, errs, want)
		}
	}
	if execs, conns := e.seen(); conns != 0 {
		t.Fatalf("the entry point was reached: %q", execs)
	}
	// With --json, the refusal is the error object.
	if _, errs, code := trajrl(t, "", "ls", "--json", "/", "trajrl", "whoami"); code != 2 ||
		errs != `{"error":"this looks like several commands on one line (\"ls --json / trajrl whoami\"); run them one per line, e.g. trajrl ls, then trajrl whoami","code":2}`+"\n" {
		t.Errorf("--json: %d %q", code, errs)
	}
	for _, args := range [][]string{
		{"comment", "web", "build", "/", "test", "box"},
		{"comment", "web", "run", "trajrl", "ls", "daily"},
		{"tag", "web", "trajrl", "new"},
		{"show", "trajrl", "--json"},
		{"rm", "trajrl", "--yes"},
		{"rename", "web", "trajrl"},
		{"entry", "ls", "/", "x"},
	} {
		out, errs, code := trajrl(t, "", args...)
		sent := strings.Join(args, " ")
		if args[0] == "entry" {
			sent = strings.Join(args[1:], " ")
		}
		if code != 0 || out != "ran: "+sent+"\n" {
			t.Errorf("trajrl %q: %d %q %q", args, code, out, errs)
		}
	}
}

func TestVersionJSON(t *testing.T) {
	out, errs, code := trajrl(t, "", "version", "--json")
	t.Logf("trajrl version --json: %s", out)
	if code != 0 || errs != "" || out != `{"version":"`+version+`","min_entry":null}`+"\n" {
		t.Fatalf("version --json: %d %q %q", code, out, errs)
	}
	if out, _, code := trajrl(t, "", "version"); code != 0 || out != "trajrl "+version+"\n" {
		t.Fatalf("version: %d %q", code, out)
	}
}

// bootEntry is an entry point that makes web and shows it, but hands over
// no TD: unlock web fails at the platform.
func bootEntry(t *testing.T) *fakeEntry {
	return newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
		switch withoutRequestID(cmd) {
		case "new web --size small":
			fmt.Fprintln(out, "web: created")
		case "show web --json":
			fmt.Fprintln(out, `{"name":"web","id":"`+idA+`","state":"waiting for its owner's key"}`)
		case "unlock web":
			fmt.Fprintln(errw, "web has no TD waiting")
			return 1
		default:
			fmt.Fprintf(errw, "unexpected: %s\n", cmd)
			return 2
		}
		return 0
	})
}

// ownerKeyFile makes the owner's key file under passphrase pass.
func ownerKeyFile(t *testing.T, h *home, pass string) string {
	t.Helper()
	m, err := ownerkey.NewMaster()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Wipe()
	if err := m.WriteKeyFile(filepath.Join(h.sbxkey, "owner.key"), []byte(pass)); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(h.dir, "pass")
	if err := os.WriteFile(file, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// No terminal and no passphrase given: exit 3, with --json the one error
// object, and nothing is read from stdin or sent to the entry point.
func TestPassphraseNoTerminal(t *testing.T) {
	e := bootEntry(t)
	h := newHome(t, e)
	t.Setenv("TRAJRL_PASSPHRASE_FILE", "")
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	ownerKeyFile(t, h, "a passphrase of length")
	const msg = "the owner key needs its passphrase: give -passphrase-file or TRAJRL_PASSPHRASE_FILE, or a command that prints it, -passphrase-cmd or TRAJRL_PASSPHRASE_CMD"
	for _, args := range [][]string{{"unlock", "web", "--json"}, {"start", "--json", "web"}, {"new", "web", "--size", "small", "--json"}} {
		out, errs, code := trajrl(t, "a passphrase of length\n", args...)
		if code != 3 || out != "" || lastLine(errs) != `{"error":"`+msg+`","code":3}` {
			t.Errorf("trajrl %q: %d %q %q", args, code, out, errs)
		}
	}
	if _, errs, code := trajrl(t, "", "unlock", "web"); code != 3 || lastLine(errs) != "trajrl: "+msg {
		t.Errorf("unlock web: %d %q", code, errs)
	}
	if execs, _ := e.seen(); slices.ContainsFunc(execs, func(x string) bool { return x != "show web --json" }) {
		t.Fatalf("the entry point was reached: %q", execs)
	}
}

// new NAME --size small --json: --json is trajrl's, taken off the
// platform's new; the passphrase comes from TRAJRL_PASSPHRASE_FILE; an
// unlock that fails is the error object on stderr, nothing on stdout.
func TestBootJSONFlagIsTrajrls(t *testing.T) {
	e := bootEntry(t)
	h := newHome(t, e)
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, h, "a passphrase of length"))
	out, errs, code := trajrl(t, "", "new", "web", "--size", "small", "--json")
	if code != 1 || out != "" {
		t.Fatalf("new --json: %d %q %q", code, out, errs)
	}
	var e1 struct {
		Error string `json:"error"`
		Code  int    `json:"code"`
	}
	if err := json.Unmarshal([]byte(lastLine(errs)), &e1); err != nil || e1.Code != 1 || !strings.Contains(e1.Error, "web has no TD waiting") {
		t.Fatalf("new --json, stderr %q: %+v %v", errs, e1, err)
	}
	t.Logf("trajrl new web --size small --json, its stderr's last line: %s", lastLine(errs))
	if execs, _ := e.seen(); len(execs) < 3 || withoutRequestID(execs[0]) != "new web --size small" {
		t.Fatalf("the entry point was asked %q", execs)
	}
	// The entry point not there: 255.
	gone := *h.cfg
	gone.Entry = "127.0.0.1:1"
	if err := gone.save(); err != nil {
		t.Fatal(err)
	}
	if out, errs, code := trajrl(t, "", "unlock", "web", "--json"); code != 255 || out != "" || !strings.HasPrefix(lastLine(errs), `{"error":`) || !strings.HasSuffix(lastLine(errs), `"code":255}`) {
		t.Fatalf("unlock, no entry point: %d %q %q", code, out, errs)
	}
}

// fakeSSH puts a stand-in ssh first on PATH: it runs the remote command
// here with sh, as the sandbox's shell would; web gets a verified host key.
func fakeSSH(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh for the stand-in ssh")
	}
	bin := t.TempDir()
	script := "#!/bin/sh\nwhile [ $# -gt 0 ]; do case $1 in root@*) shift; break;; esac; shift; done\nexec sh -c \"$*\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	putRecord(t, ownerkey.Record{ID: idA, Name: "web", SSHHostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", Policy: "img"})
}

// exec --json: NDJSON lines (stdout and stderr base64), the last
// {"exit_code": N}, and trajrl's exit status the command's; -cwd, -env
// (and -e) and -stdin reach the command.
func TestExecJSON(t *testing.T) {
	h := newHome(t, newFakeEntry(t, echo))
	fakeSSH(t)
	args := []string{"exec", "-cwd", h.dir, "-env", "A=1", "-e", "B=it's", "-timeout", "9", "-stdin", "web", "--json", "--", "sh", "-c", "echo \"$A $B $(pwd)\"; cat; echo a warning >&2; exit 7"}
	out, errs, code := trajrl(t, "some input", args...)
	t.Logf("trajrl exec --json, stdout:\n%s", out)
	if code != 7 || errs != "" {
		t.Fatalf("exec --json: %d %q %q", code, out, errs)
	}
	var stdout, stderr []byte
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines[:len(lines)-1] {
		var v sbxapi.Line
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatal(err)
		}
		stdout, stderr = append(stdout, v.Stdout...), append(stderr, v.Stderr...)
	}
	if string(stdout) != "1 it's "+h.dir+"\nsome input" || string(stderr) != "a warning\n" || lines[len(lines)-1] != `{"exit_code":7}` {
		t.Fatalf("exec --json stdout: %q %q %q", stdout, stderr, lines[len(lines)-1])
	}
	// Without --json, as it was: the bytes themselves.
	out, errs, code = trajrl(t, "", "exec", "web", "--", "sh", "-c", "echo out; echo a warning >&2; exit 7")
	if code != 7 || out != "out\n" || errs != "a warning\n" {
		t.Fatalf("exec: %d %q %q", code, out, errs)
	}
}

// cp --json: {"direction", "path", "bytes"} on stdout, both ways; the
// account for people on stderr.
func TestCpJSON(t *testing.T) {
	h := newHome(t, newFakeEntry(t, echo))
	fakeSSH(t)
	local := filepath.Join(h.dir, "notes.txt")
	os.WriteFile(local, []byte("twelve bytes"), 0o644)
	remote := filepath.Join(h.dir, "remote.txt")
	out, errs, code := trajrl(t, "", "cp", "--json", local, "web:"+remote)
	t.Logf("trajrl cp --json (in): %s", out)
	if b, _ := os.ReadFile(remote); code != 0 || out != `{"direction":"in","path":"`+remote+`","bytes":12}`+"\n" || !strings.Contains(errs, "12 bytes") || string(b) != "twelve bytes" {
		t.Fatalf("cp in --json: %d %q %q", code, out, errs)
	}
	back := filepath.Join(h.dir, "back")
	out, _, code = trajrl(t, "", "cp", "web:"+remote, back, "--json")
	t.Logf("trajrl cp --json (out): %s", out)
	if b, _ := os.ReadFile(back); code != 0 || out != `{"direction":"out","path":"`+remote+`","bytes":12}`+"\n" || string(b) != "twelve bytes" {
		t.Fatalf("cp out --json: %d %q %q", code, out, b)
	}
	// The sandbox's refusal: 1, the error object.
	out, errs, code = trajrl(t, "", "cp", "web:"+h.dir+"/nothere", back, "--json")
	if code != 1 || out != "" || !strings.HasPrefix(errs, `{"error":"web:`+h.dir+`/nothere: cat: `) || !strings.HasSuffix(errs, `No such file or directory","code":1}`+"\n") {
		t.Fatalf("cp of no file: %d %q %q", code, out, errs)
	}
	// Stdout is the result: a file to stdout is refused.
	if _, errs, code = trajrl(t, "", "cp", "--json", "web:"+remote, "-"); code != 2 || !strings.Contains(errs, `"code":2`) {
		t.Fatalf("cp --json to stdout: %d %q", code, errs)
	}
}

// The sandbox not reached while the platform shows it waiting for its
// owner's key: exit 3, and what to run.
func TestExecWaitsForKey(t *testing.T) {
	newHome(t, bootEntry(t))
	out, errs, code := trajrl(t, "", "exec", "--json", "web", "--", "true")
	if code != 3 || out != "" || !strings.Contains(lastLine(errs), `web waits for its owner's key: run trajrl unlock web","code":3}`) {
		t.Fatalf("exec of a sandbox waiting for its key: %d %q %q", code, out, errs)
	}
}
