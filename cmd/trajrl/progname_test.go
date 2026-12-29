package main

import (
	"strings"
	"testing"
)

// The program goes by stator only when it is started by that name: a link or a copy, with or without a
// directory and, on Windows, .exe.
func TestProgName(t *testing.T) {
	for arg0, want := range map[string]string{
		"trajrl":                    "trajrl",
		"/usr/local/bin/trajrl":     "trajrl",
		"stator":                    "stator",
		"/home/u/.local/bin/stator": "stator",
		`C:\Users\u\bin\stator.exe`: "stator",
		`C:\Users\u\bin\STATOR.EXE`: "stator",
		"./trajrl.test":             "trajrl",
		"/opt/stator/trajrl":        "trajrl",
		"stator-helper":             "trajrl",
		"":                          "trajrl",
	} {
		if got := progName(arg0, ""); got != want {
			t.Errorf("progName(%q) = %q, want %q", arg0, got, want)
		}
	}
	// TRAJRL_AS=stator says the name where a link cannot (stator.cmd on Windows); any other value says nothing
	for as, want := range map[string]string{"stator": "stator", "": "trajrl", "trajrl": "trajrl", "Stator": "trajrl", "x": "trajrl"} {
		if got := progName(`C:\bin\trajrl.exe`, as); got != want {
			t.Errorf("TRAJRL_AS=%q: %q, want %q", as, got, want)
		}
	}
}

// What is not a message keeps one name or takes both: the release file is trajrl-OS-ARCH whichever name the
// program is run by (stator update asked for a file no release has), and the proxy's lines are known by either.
func TestNamesThatDoNotFollowProg(t *testing.T) {
	was := prog
	defer func() { prog = was }()
	for _, name := range progNames {
		prog = name
		if got := releaseAsset(); !strings.HasPrefix(got, "trajrl-") {
			t.Errorf("run as %s: the release file is %q", name, got)
		}
		for _, l := range []string{"trajrl proxy: no route\n", "stator proxy: no route\n"} {
			if !isProxyLine(l) {
				t.Errorf("run as %s: %q is not taken for the proxy's line", name, l)
			}
		}
		if isProxyLine("ssh: stator proxy: x\n") || isProxyLine("debug1: trajrl proxy\n") {
			t.Errorf("run as %s: a line of ssh's own is taken for the proxy's", name)
		}
	}
}
