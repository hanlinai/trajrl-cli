package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func muxPrefix(host string) string {
	h := sha256.Sum256([]byte(host))
	return filepath.Join(dir(), "cm", hex.EncodeToString(h[:6]))
}

func muxPath(host, key string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	k := sha256.Sum256([]byte(key))
	p := muxPrefix(host) + "-" + hex.EncodeToString(k[:4])
	if !filepath.IsAbs(p) || len(p) > 86 || strings.ContainsAny(p, `%"`) || os.MkdirAll(filepath.Dir(p), 0o700) != nil {
		return ""
	}
	l, err := net.Listen("unix", p+"."+strconv.Itoa(os.Getpid()))
	if err != nil {
		return ""
	}
	l.Close()
	return p
}

func joinShared(p string) []string {
	return []string{"-o", "ControlMaster=no", "-o", `ControlPath="` + p + `"`, "-o", "LogLevel=DEBUG3"}
}

const muxOpenWait = 5 * time.Second

func sshLog(opts []string) string {
	if i := slices.Index(opts, "-E"); i >= 0 && i+1 < len(opts) {
		return opts[i+1]
	}
	return ""
}

type muxLog struct {
	hello, opened, direct, exited bool
	master                        string
}

var masterAlive = regexp.MustCompile(`mux_client_request_alive: done pid = (\d+)`)

var masterRunning = regexp.MustCompile(`Master running \(pid=(\d+)\)`)

func pidIn(re *regexp.Regexp, b []byte) string {
	if m := re.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return ""
}

func muxSaid(log string) (m muxLog) {
	b, _ := os.ReadFile(log)
	m.hello = bytes.Contains(b, []byte("master version"))
	m.opened = bytes.Contains(b, []byte("master session id"))
	m.direct = bytes.Contains(b, []byte("disabling multiplexing")) || bytes.Contains(b, []byte("Executing proxy command"))
	m.exited = bytes.Contains(b, []byte("Received exit status from master"))
	m.master = pidIn(masterAlive, b)
	return m
}

func (m muxLog) lost(p string) bool {
	if m.exited || m.direct {
		return false
	}
	running, err := askSharedSaid(p, "check")
	return err != nil || m.master != "" && pidIn(masterRunning, running) != m.master
}

func (m muxLog) waiting() bool { return m.hello && !m.opened && !m.direct }

func joinedSSH(ctx context.Context, p string, args []string, log string, stdin io.Reader, stdout, stderr io.Writer) (code int, stalled bool, err error) {
	os.WriteFile(log, nil, 0o600)
	cmd := exec.CommandContext(ctx, "ssh", slices.Concat(joinShared(p), args)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	var in io.WriteCloser
	if _, ok := stdin.(*os.File); stdin != nil && !ok {
		cmd.Stdin = nil
		if in, err = cmd.StdinPipe(); err != nil {
			return 0, false, err
		}
	}
	copied := make(chan struct{})
	release := func(send bool) {
		switch {
		case in == nil:
			close(copied)
		case send:
			go func() {
				io.Copy(in, stdin)
				in.Close()
				close(copied)
			}()
		default:
			in.Close()
			close(copied)
		}
	}
	unuse := useShared(p)
	defer func() { unuse() }()
	if err := cmd.Start(); err != nil {
		return 0, false, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	began := time.Now()
	kept := false
	for {
		select {
		case err = <-done:
			release(false)
			if muxSaid(log).waiting() && ctx.Err() == nil {
				return 0, true, nil
			}
			code, err = exitStatus(err)
			return code, false, err
		case <-tick.C:
		}
		m := muxSaid(log)
		if m.opened || m.direct || !m.hello && time.Since(began) > time.Second {
			break
		}
		if m.waiting() && !kept && time.Since(began) > muxOpenWait {
			unuse()
			alone, ok := aloneOnShared(p)
			if kept = !ok; kept {
				unuse = useShared(p)
				continue
			}
			askShared(p, "exit")
			alone()
			cmd.Process.Kill()
			release(false)
			<-done
			if muxSaid(log).opened {
				return 255, false, errors.New("the shared connection stalled after the command started; it may have run, so it was not run again")
			}
			return 0, true, nil
		}
	}
	release(true)
	err = <-done
	<-copied
	code, err = exitStatus(err)
	return code, false, err
}

func exitStatus(err error) (int, error) {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

func sharedLog(p string) string { return p + ".log" }

const sharedLockWait = 10 * time.Second

func startShared(ctx context.Context, p string, args []string) (shared, ok bool) {
	if muxAlive(p) {
		return true, true
	}
	unlock, locked := lockShared(ctx, p, sharedLockWait)
	if !locked {
		return false, true
	}
	defer unlock()
	switch err := askShared(p, "check"); {
	case err == nil:
		return true, true
	case errors.Is(err, context.DeadlineExceeded):
		os.Remove(p)
	}
	log := sharedLog(p)
	os.WriteFile(log, nil, 0o600)
	cmd := exec.CommandContext(ctx, "ssh", append([]string{"-E", log, "-f", "-N", "-o", "ControlMaster=auto", "-o", `ControlPath="` + p + `"`, "-o", "ControlPersist=600",
		"-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"}, args...)...)
	cmd.Env = append(os.Environ(), proxyLog+"="+log)
	detach(cmd)
	return true, cmd.Run() == nil
}

const preopenName = "TRAJRL_PREOPEN"

// preopenWait is how long the connection opened while a sandbox comes up
// waits at the entry point for the sandbox to be carried (keycmd's too).
const preopenWait = 50 * time.Second

func preopen(name string) {
	if runtime.GOOS == "windows" {
		return
	}
	cmd := exec.Command(selfPath())
	cmd.Env = append(os.Environ(), preopenName+"="+name, "TRAJRL_NO_UPDATE=1")
	detach(cmd)
	if cmd.Start() == nil {
		cmd.Process.Release()
	}
}

func preopenShared(name string) {
	c, err := loadConfig()
	if err != nil {
		return
	}
	argv, host, key, done, err := sandboxArgv(c, name)
	if err != nil {
		return
	}
	defer done()
	if p := muxPath(host, key); p != "" {
		os.Setenv(proxyQuiet, "1")
		os.Setenv(proxyWait, "1")
		os.Setenv(proxyBy, time.Now().Add(preopenWait).Format(time.RFC3339Nano))
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		for try := 1; try <= 3; try++ {
			if shared, ok := startShared(ctx, p, argv); !shared || ok {
				return
			}
			time.Sleep(time.Second)
		}
	}
}

const askSharedWait = 5 * time.Second

func askShared(p, what string) error {
	_, err := askSharedSaid(p, what)
	return err
}

func askSharedSaid(p, what string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), askSharedWait)
	defer cancel()
	said, err := exec.CommandContext(ctx, "ssh", "-o", `ControlPath="`+p+`"`, "-O", what, "trajrl").CombinedOutput()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return said, err
}

func muxAlive(p string) bool { return askShared(p, "check") == nil }

func closeShared(args []string) {
	if runtime.GOOS == "windows" {
		return
	}
	c, err := loadConfig()
	if err != nil || c.Domain == "" {
		return
	}
	for _, a := range args {
		if !ownerkey.ValidName(a) {
			continue
		}
		host := a + "." + c.Domain
		ps, _ := filepath.Glob(muxPrefix(host) + "-*")
		for _, p := range ps {
			if strings.Contains(filepath.Base(p), ".") {
				continue
			}
			if askShared(p, "stop") != nil {
				os.Remove(p)
			}
		}
	}
}
