//go:build unix

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func TestPBTLostConnectionIsNoExitStatus(t *testing.T) {
	_, sb, _ := sharedHome(t, "running")
	t.Setenv("TRAJRL_TEST_MAIN", "1")
	for _, name := range []string{proxyQuiet, proxyLog, proxyBy} {
		t.Setenv(name, os.Getenv(name))
	}
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	check := func(rt *rapid.T, code int, signal, cut, replaced bool) {
		last := fmt.Sprintf("exit %d", code)
		if signal {
			last, code = "kill -9 $$", 255
		}
		began, end := filepath.Join(t.TempDir(), "began"), filepath.Join(t.TempDir(), "end")
		_, host, key, done, err := sandboxArgv(c, "web")
		if err != nil {
			rt.Fatal(err)
		}
		done()
		p := muxPath(host, key)
		defer func() {
			os.WriteFile(end, nil, 0o600)
			exec.Command("ssh", "-o", `ControlPath="`+p+`"`, "-O", "exit", "web").Run()
			sb.cut()
		}()
		type result struct {
			code int
			err  error
		}
		got := make(chan result, 1)
		go func() {
			script := fmt.Sprintf("touch %s; for i in $(seq 100); do [ -e %s ] && break; sleep 0.05; done; %s", began, end, last)
			code, err := inSandbox(context.Background(), c, "web", script, nil, io.Discard, io.Discard)
			got <- result{code, err}
		}()
		for i := 0; ; i++ {
			if _, err := os.Stat(began); err == nil {
				break
			}
			if i > 500 {
				rt.Fatal("the command never began")
			}
			time.Sleep(10 * time.Millisecond)
		}
		sb.mu.Lock()
		first := sb.conns[len(sb.conns)-1]
		sb.mu.Unlock()
		if replaced {
			closeShared([]string{"web"})
			if code, err := inSandbox(context.Background(), c, "web", "true", nil, io.Discard, io.Discard); code != 0 || err != nil {
				rt.Fatalf("the second command: %d %v", code, err)
			}
		}
		if cut {
			first.Close()
		} else {
			os.WriteFile(end, nil, 0o600)
		}
		r := <-got
		if cut && r.err == nil {
			rt.Fatalf("a connection lost under the command (another opened since: %v) is reported as the command's own exit %d", replaced, r.code)
		}
		if !cut && (r.err != nil || r.code != code) {
			rt.Fatalf("exit %d is reported as %d, %v", code, r.code, r.err)
		}
	}
	checks := flag.Lookup("rapid.checks")
	was := checks.Value.String()
	defer checks.Value.Set(was)
	checks.Value.Set("1")
	t.Run("seed: lost after a stop elsewhere and a new connection", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { check(rt, 0, false, true, true) })
	})
	t.Run("seed: the remote shell killed by a signal", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { check(rt, 0, true, false, false) })
	})
	checks.Value.Set("20")
	rapid.Check(t, func(rt *rapid.T) {
		signal := rapid.Bool().Draw(rt, "signal")
		cut := !signal && rapid.Bool().Draw(rt, "cut")
		check(rt, rapid.SampledFrom([]int{0, 1, 7, 254, 255}).Draw(rt, "code"), signal, cut, !signal && rapid.Bool().Draw(rt, "replaced"))
	})
}
