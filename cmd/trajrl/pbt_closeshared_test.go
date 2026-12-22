//go:build unix

package main

import (
	"flag"
	"testing"

	"pgregory.net/rapid"
)

func TestPBTACommandThatBootsASandboxEndsItsSharedConnection(t *testing.T) {
	_, sb, _ := sharedHome(t, "running")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	_, host, key, done, err := sandboxArgv(c, "web")
	if err != nil {
		t.Fatal(err)
	}
	done()
	p := muxPath(host, key)
	check := func(rt *rapid.T, args []string) {
		defer sb.cut()
		first, errb := startTrajrl(t, false, "exec", "web", "--", "true")
		if err := first.Wait(); err != nil || !muxAlive(p) {
			rt.Fatalf("no shared connection to begin with: %v %s", err, errb)
		}
		cmd, _ := startTrajrl(t, false, args...)
		cmd.Wait()
		if muxAlive(p) {
			rt.Fatalf("%v leaves the connection to the VM from before it in use", args)
		}
	}
	checks := flag.Lookup("rapid.checks")
	was := checks.Value.String()
	defer checks.Value.Set(was)
	checks.Value.Set("1")
	t.Run("seed: start after the platform restarted the VM", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { check(rt, []string{"start", "web"}) })
	})
	checks.Value.Set("20")
	rapid.Check(t, func(rt *rapid.T) {
		args := []string{rapid.SampledFrom([]string{"start", "unlock", "restart", "stop"}).Draw(rt, "command"), "web"}
		if rapid.Bool().Draw(rt, "entry") {
			args = append([]string{"entry"}, args...)
		}
		if rapid.Bool().Draw(rt, "json") {
			args = append(args, "--json")
		}
		check(rt, args)
	})
}
