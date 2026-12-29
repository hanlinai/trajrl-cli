package main

import (
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func TestPBTHelpFlagSaysTheCommandAndDoesNothing(t *testing.T) {
	text := entryHelp(t)
	e := newFakeEntry(t, func(cmd string, _ io.Reader, out, errw io.Writer) int {
		if cmd != "help" {
			io.WriteString(errw, "flag: help requested\n")
			return 2
		}
		io.WriteString(out, text)
		return 0
	})
	newHome(t, e)
	type command struct {
		words []string
		own   bool
	}
	var all []command
	for _, c := range Commands {
		if !slices.Contains([]string{"sbxkey", "sbxverify", "sbxapi", "entry"}, c.Name) {
			all = append(all, command{[]string{c.Name}, true})
		}
	}
	for _, g := range Platform {
		for _, c := range g.Commands {
			all = append(all, command{strings.Fields(c.Words), false})
		}
	}
	rapid.Check(t, func(r *rapid.T) {
		c := rapid.SampledFrom(all).Draw(r, "command")
		args := slices.Clone(c.words)
		if !c.own || slices.Contains([]string{"new", "start", "restart", "unlock", "share"}, c.words[0]) {
			args = append(args, rapid.SampledFrom([][]string{nil, {"web"}, {"web", "--yes"}, {"--json"}}).Draw(r, "rest")...)
		}
		args = append(args, rapid.SampledFrom([]string{"-h", "-help", "--help"}).Draw(r, "flag"))
		out, errs, code := trajrl(t, "", args...)
		if code == 2 && slices.Contains([]string{"auth", "setup", "verify", "keys", "recovery-key"}, args[0]) {
			code = 0
		}
		if said := out + errs; code != 0 || !strings.Contains(said, c.words[0]) && !strings.HasPrefix(said, "Usage of ") || strings.Contains(said, "help requested") || strings.Contains(said, "(required)") {
			r.Fatalf("%q: %d\n%s\n%s", args, code, out, errs)
		}
		if c.words[0] == "new" && !(strings.Contains(out, "--size") && strings.Contains(out, "[-y]") && strings.Contains(out, "-policy FILE")) {
			r.Fatalf("%q does not say its flags:\n%s", args, out)
		}
		if execs, _ := e.seen(); slices.ContainsFunc(execs, func(s string) bool { return s != "help" }) {
			r.Fatalf("%q reached the platform: %q", args, execs)
		}
	})
	if _, ok := helpFor([]string{"new", "web", "--", "-h"}); ok {
		t.Error("-h after -- is not a question for help")
	}
	if _, ok := helpFor([]string{"exec", "web", "--", "ls", "-h"}); ok {
		t.Error("exec: -h of the sandbox's command is taken for help")
	}
}

func TestPBTOnboardNextIsWhatItsMessageSays(t *testing.T) {
	newHome(t, nil)
	t.Setenv("TRAJRL_TOKEN", "")
	t.Setenv("SSH_AUTH_SOCK", "")
	out, _, _ := trajrl(t, "", "onboard", "--json")
	var rep onboardReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Setup {
		if _, run, ok := strings.Cut(s.Message, "run "+prog+" "); ok && !strings.HasPrefix(run, strings.TrimPrefix(s.Next, prog+" ")) {
			t.Errorf("%s says %q, but its next is %q", s.Name, s.Message, s.Next)
		}
	}
}
