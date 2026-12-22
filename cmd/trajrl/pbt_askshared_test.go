//go:build unix

package main

import (
	"context"
	"flag"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"pgregory.net/rapid"
)

func TestPBTASilentMasterHoldsNoCommandUp(t *testing.T) {
	_, sb, _ := sharedHome(t, "running")
	t.Setenv("TRAJRL_TEST_MAIN", "1")
	for _, name := range []string{proxyQuiet, proxyLog, proxyBy} {
		t.Setenv(name, os.Getenv(name))
	}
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
	check := func(rt *rapid.T, silent, stop bool) {
		defer sb.cut()
		os.Remove(p)
		if silent {
			l, err := net.Listen("unix", p)
			if err != nil {
				rt.Fatal(err)
			}
			l.(*net.UnixListener).SetUnlinkOnClose(false)
			defer l.Close()
		}
		if stop {
			began := time.Now()
			closeShared([]string{"web"})
			if took := time.Since(began); took > 8*time.Second {
				rt.Fatalf("ending the shared connection took %v", took)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if code, err := inSandbox(ctx, c, "web", "exit 7", nil, io.Discard, io.Discard); code != 7 || err != nil {
			rt.Fatalf("silent master %v, stop first %v: %d %v", silent, stop, code, err)
		}
		askShared(p, "exit")
	}
	checks := flag.Lookup("rapid.checks")
	was := checks.Value.String()
	defer checks.Value.Set(was)
	checks.Value.Set("1")
	t.Run("seed: a master that does not answer", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { check(rt, true, false) })
	})
	checks.Value.Set("6")
	rapid.Check(t, func(rt *rapid.T) {
		check(rt, rapid.Bool().Draw(rt, "silent"), rapid.Bool().Draw(rt, "stop"))
	})
}
