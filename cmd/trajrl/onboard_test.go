package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestOnboardWithoutTerminal(t *testing.T) {
	newHome(t, nil)
	t.Setenv("TRAJRL_TOKEN", "")
	t.Setenv("NO_COLOR", "")

	out, errs, code := trajrl(t, "", "onboard", "--json")
	if code != 1 || errs != "" {
		t.Fatalf("onboard --json: %d %q", code, errs)
	}
	var rep onboardReport
	d := json.NewDecoder(strings.NewReader(out))
	d.DisallowUnknownFields()
	if err := d.Decode(&rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var names []string
	for _, s := range rep.Setup {
		names = append(names, s.Name)
		if s.Status == "ok" || s.Next == "" {
			t.Errorf("step %+v on an empty machine", s)
		}
	}
	if !slices.Equal(names, []string{"sign-in", "ssh-key", "entry", "owner-key", "policies"}) || rep.Ready || rep.Next != "trajrl auth login" {
		t.Fatalf("%+v", rep)
	}

	out, errs, code = trajrl(t, "y\n1\n\n", "onboard")
	if code != 1 || errs != "" || strings.Contains(out, "\x1b") {
		t.Fatalf("onboard: %d %q\n%s", code, errs, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 6 || lines[0] != "✗ Sign in: not yet" || lines[5] != "next: trajrl auth login, then trajrl onboard" {
		t.Fatalf("onboard:\n%s", out)
	}
}
