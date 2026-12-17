package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/userverify"
)

// trajrl says who it is on every connection to the entry point, which
// answers no other SSH client: SSH-2.0-trajrl_VERSION, VERSION being what
// trajrl version prints.
func init() { userverify.SetVersion(version) }

// proxyCmd is "proxy HOST PORT", ssh's ProxyCommand in the lines setup
// installs ("ProxyCommand /path/to/trajrl proxy %h %p"): it logs in to
// the configured entry point, its key pinned, and carries ssh's
// connection to HOST:PORT (NAME.DOMAIN:22) through it. Its standard output
// is that connection: nothing else is ever written there. It asks no
// question; an error goes to stderr, with exit status 255 as ssh's own.
func proxyCmd(args []string) int {
	return proxy(args, os.Stdin, os.Stdout, os.Stderr)
}

func proxy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	say := func(format string, a ...any) int {
		w := stderr
		if f, err := os.OpenFile(os.Getenv(proxyLog), os.O_WRONLY|os.O_APPEND, 0); err == nil {
			defer f.Close()
			w = f
		}
		fmt.Fprintf(w, prog+" proxy: "+format+"\n", a...)
		return 255
	}
	if len(args) != 3 {
		fmt.Fprintf(stderr, "usage: %s proxy %s (ssh's ProxyCommand: %s proxy %%h %%p)\n", prog, proxyUsage, prog)
		return 2
	}
	c, err := loadConfig()
	if err != nil {
		return say("%v", err)
	}
	by := time.Now().Add(ownerkey.LimitedWaitMax)
	if t, err := time.Parse(time.RFC3339Nano, os.Getenv(proxyBy)); err == nil && t.Before(by) {
		by = t
	}
	entry, err := dialEntry(c, by)
	if err != nil {
		return say("%v", err)
	}
	defer entry.Close()
	waiting := os.Getenv(proxyWait) != ""
	for try := 1; ; {
		err = userverify.Proxy(entry, args[1], args[2], stdin, stdout)
		if waiting && (errors.Is(err, userverify.ErrNotCarried) || errors.Is(err, userverify.ErrClosedEarly)) && time.Now().Add(proxyWaitStep).Before(by) {
			time.Sleep(proxyWaitStep)
			continue
		}
		if !errors.Is(err, userverify.ErrClosedEarly) || try >= earlyTries {
			break
		}
		earlyPause(try)
		try++
	}
	if err != nil {
		if name, ok := strings.CutSuffix(args[1], "."+c.Domain); ok && errors.Is(err, userverify.ErrNotCarried) && c.Domain != "" && ownerkey.ValidName(name) && os.Getenv(proxyQuiet) == "" {
			err = nextStep(c, name, err)
		}
		return say("%v", err)
	}
	return 0
}

const proxyQuiet = "TRAJRL_PROXY_QUIET"

// proxyWait: the sandbox is still coming up (the connection trajrl opens
// while it waits for SSH logins): a refusal, or a connection closed before
// SSH began, is asked again every proxyWaitStep over the same entry
// connection until proxyBy.
const proxyWait = "TRAJRL_PROXY_WAIT"

const proxyWaitStep = 250 * time.Millisecond

const proxyLog = "TRAJRL_PROXY_LOG"

// proxyBy is when trajrl proxy stops trying the entry point again: the
// command's time limit, for one that runs ssh with one.
const proxyBy = "TRAJRL_PROXY_BY"

// proxyUsage is proxy's usage, as the command table has it.
const proxyUsage = "HOST PORT"
