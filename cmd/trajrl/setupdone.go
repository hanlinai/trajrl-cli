package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

const setupWait = 5 * time.Minute

const setupLog = "/var/lib/tdx-sandbox/setup.log"

// setupState prints one line, ok, running, unknown or failed with the exit status, and after a failure the end of the
// script's output.
func setupState(dir string, wait time.Duration) string {
	return fmt.Sprintf(`u=tdx-sandbox-setup.service; n=0
while :; do
	p=; [ ! -e %[1]s/setup ] || p=1
	s=$(systemctl show -p ActiveState --value $u 2>/dev/null) || { echo unknown; exit 0; }
	r=$(systemctl show -p Result --value $u) c=$(systemctl show -p ExecMainStatus --value $u)
	case $s in
	failed) echo "failed $r $c"; tail -n 20 %[1]s/setup.log; exit 0 ;;
	inactive) if [ -z "$p" ]; then echo ok; exit 0; fi ;;
	active) echo ok; exit 0 ;;
	esac
	[ $n -lt %[2]d ] || { echo running; exit 0; }
	n=$((n+1)); sleep 1
done`, dir, int(wait/time.Second))
}

func setupDone(c *config, name string, wait time.Duration) error {
	fmt.Fprintf(os.Stderr, "Waiting for your setup script in %s (up to %v; Ctrl-C leaves it running)...\n", name, wait)
	ctx, cancel := context.WithTimeout(context.Background(), wait+time.Minute)
	defer cancel()
	var out, errs bytes.Buffer
	code, err := inSandbox(ctx, c, name, setupState("/var/lib/tdx-sandbox", wait), strings.NewReader(""), &out, &errs)
	if err != nil || code != 0 {
		out.Reset()
		out.WriteString("unknown")
	}
	said, failed := setupSaid(name, out.String())
	if failed {
		return errors.New(said)
	}
	fmt.Fprintln(os.Stderr, said)
	return nil
}

func setupSaid(name, out string) (said string, failed bool) {
	first, tail, _ := strings.Cut(out, "\n")
	see := fmt.Sprintf("%s exec %s -- cat %s", prog, name, setupLog)
	switch f := strings.Fields(first); {
	case len(f) == 1 && f[0] == "ok":
		return "Your setup script is done.", false
	case len(f) == 1 && f[0] == "running":
		return "Your setup script still runs. Its output so far: " + see, false
	case len(f) == 3 && f[0] == "failed":
		why := "ended with exit status " + ownerkey.Printable(f[2])
		if f[1] != "exit-code" {
			why = "was ended: " + ownerkey.Printable(f[1])
		}
		lines := strings.Split(strings.TrimRight(tail, "\n"), "\n")
		for i := range lines {
			lines[i] = "  " + ownerkey.Printable(lines[i])
		}
		return fmt.Sprintf("%s runs and is yours, but its setup script %s; it is not run again. The end of its output:\n%s\nAll of it: %s", name, why, strings.Join(lines, "\n"), see), true
	}
	return "Whether your setup script worked could not be read: " + see, false
}
