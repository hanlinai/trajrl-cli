package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func restoreCmd(args []string) int {
	usage := func() int {
		return fail(clierr.Usage, "usage: %s restore NAME --offer ID [-y] [flags of start] [--json]", prog)
	}
	if len(args) < 2 || strings.HasPrefix(args[1], "-") {
		return usage()
	}
	name, id, yes := args[1], "", false
	var rest []string
	for i := 2; i < len(args); i++ {
		f, v, has := strings.Cut(args[i], "=")
		switch {
		case f == "-offer" || f == "--offer":
			if !has {
				if i++; i == len(args) {
					return usage()
				}
				v = args[i]
			}
			if id != "" {
				return fail(clierr.Usage, "--offer is given more than once: give it once")
			}
			id = v
		case args[i] == "-y" || args[i] == "--yes":
			yes = true
		default:
			rest = append(rest, args[i])
		}
	}
	if id == "" {
		return usage()
	}
	if !ownerkey.ValidName(name) {
		return fail(clierr.Usage, "%q is not a sandbox name", name)
	}
	line, err := keycmd.ParseNew([]string{"new", name, "--offer", id})
	if err != nil {
		return fail(clierr.Usage, "%v", err)
	}
	asked, err := line.Asked()
	if err != nil {
		return fail(clierr.Usage, "%v", err)
	}
	if asked.Size != "" {
		return fail(clierr.Usage, "%s is a GPU machine, rented whole with a new sandbox (%s new --offer %s): a backup is not put there", id, prog, id)
	}
	c, err := loadConfig()
	if err != nil {
		return fail(clierr.Transport, "%v", err)
	}
	if err := needAccessKey(c, args); err != nil {
		return fail(clierr.Failed, "%v", err)
	}
	dir := flagValue(args, "dir")
	if dir == "" {
		dir = keycmd.DefaultDir()
	}
	given := map[string]bool{}
	for _, f := range []string{"entry", "addr", "i", "policy"} {
		given[f] = givenFlag(args, f)
	}
	bootReady("restore", interactive() && !jsonMode)(given, dir)
	shape := id[strings.LastIndex(id, ":")+1:]
	what := fmt.Sprintf("%s's newest backup is put on %s: %s then lives on that machine, at that offer's price, and everything written since that backup is lost", name, id, name)
	switch {
	case yes:
	case !interactive() || jsonMode:
		again := prog + " " + shellJoin(args) + " -y"
		return failNext(clierr.NeedsOwner, again, "%s; without a terminal to confirm on, it is done only with -y: %s", what, again)
	case !noYes(what + ". Restore it there?"):
		fmt.Fprintln(os.Stderr, "Not restored; nothing was changed.")
		return 1
	}
	if code := forward(c, []string{"restore", name, "--offer", id, "--yes"}, bytes.NewReader(nil), os.Stderr, os.Stderr); code != 0 {
		return code
	}
	fmt.Fprintf(os.Stderr, "%s is on %s now and waits for your key there. If the unlock that follows does not finish: %s unlock %s -accept-shape %s\n", name, id, prog, name, shape)
	return bootCmd(append([]string{"start", name, "-accept-shape", shape}, rest...))
}
