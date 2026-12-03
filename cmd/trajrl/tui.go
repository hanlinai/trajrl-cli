package main

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/term"

	"github.com/hanlinai/trajrl-cli/internal/tui"
)

// noArgs is trajrl with no arguments, in a terminal or not: the command
// table and the command to run next, exit 0. It never opens the screen.
func noArgs() int {
	help(os.Stdout)
	next := make(chan string, 1)
	go func() {
		st, _ := loadStatus()
		next <- st.Next
	}()
	select {
	case n := <-next:
		if n != "" {
			fmt.Println("\nnext: " + n)
		}
	case <-time.After(noticeTimeout):
	}
	return 0
}

// dashboardCmd is "dashboard" (and "tui"): the screen, asked for by name.
// Without a terminal it refuses and says what an agent uses instead; on a
// machine not set up it says what to run and does not open.
func dashboardCmd(args []string) int {
	if len(args) != 1 {
		return fail(2, "usage: %s %s", prog, args[0])
	}
	if !interactive() {
		return fail(2, "%s needs a terminal on stdin and stdout; scripts and agents use: %s status --json, and the commands of %s help", args[0], prog, prog)
	}
	return runTUI()
}

// interactive: stdin and stdout are a terminal a screen can be drawn on.
func interactive() bool {
	return os.Getenv("TERM") != "dumb" && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

// runTUI shows the screen. Its data is loadStatus's, the details the entry
// point's "show NAME --json", and every key runs trajrl itself again.
func runTUI() int {
	self, err := os.Executable()
	if err != nil {
		return fail(1, "%v", err)
	}
	st, err := loadStatus()
	if err == nil && (!st.Configured || len(st.Sandboxes) == 0 && st.Blocking() != nil) {
		return failNext(1, st.Next, "this machine is not set up: run %s", st.Next)
	}
	first := make(chan func() (tui.Status, error), 1)
	first <- func() (tui.Status, error) { return st, err }
	cmds := make([]tui.Command, len(Commands))
	for i, c := range Commands {
		cmds[i] = tui.Command{Name: c.Name, Usage: c.Usage, Help: c.Help}
	}
	err = tui.Run(tui.Options{
		Prog:     prog,
		Commands: cmds,
		Load: func() (tui.Status, error) {
			select {
			case f := <-first:
				return f()
			default:
				return loadStatus()
			}
		},
		Show: func(name string) ([]byte, error) {
			c, err := loadConfig()
			if err != nil {
				return nil, err
			}
			return entryOutput(c, "show", name, "--json")
		},
		Runner: tui.ExecRunner{Self: self},
		Flags:  screenFlags,
		Copy:   tui.CopyOSC52,
	})
	if err != nil {
		return fail(1, "%v", err)
	}
	return 0
}
