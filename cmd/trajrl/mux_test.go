//go:build unix

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

type shellSandbox struct {
	addr, key string
	mu        sync.Mutex
	conns     []net.Conn
}

func (s *shellSandbox) cut() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

type slowReader struct{ r io.Reader }

func (s slowReader) Read(p []byte) (int, error) {
	time.Sleep(20 * time.Millisecond)
	return s.r.Read(p[:min(len(p), 16<<10)])
}

func newShellSandbox(t *testing.T) *shellSandbox {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &shellSandbox{addr: l.Addr().String(), key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
	t.Cleanup(s.cut)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go func() {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						nc.Reject(ssh.Prohibited, "no")
						continue
					}
					ch, r, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						defer ch.Close()
						for req := range r {
							if req.Type != "exec" {
								if req.WantReply {
									req.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							ssh.Unmarshal(req.Payload, &p)
							req.Reply(true, nil)
							cmd := exec.Command("sh", "-c", p.Cmd)
							cmd.Stdin, cmd.Stdout, cmd.Stderr = slowReader{ch}, ch, ch.Stderr()
							code := 0
							if err := cmd.Run(); err != nil {
								code = 255
								if ee, ok := err.(*exec.ExitError); ok {
									code = ee.ExitCode()
								}
								if code < 0 {
									ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
										Signal     string
										CoreDumped bool
										Error      string
										Lang       string
									}{"KILL", false, "", ""}))
									return
								}
							}
							ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(code)))
							return
						}
					}()
				}
			}()
		}
	}()
	return s
}

func sharedHome(t *testing.T, state string) (*home, *shellSandbox, *fakeEntry) {
	t.Helper()
	needPrograms(t, "ssh")
	sb := newShellSandbox(t)
	e := newFakeEntry(t, func(cmd string, _ io.Reader, out, _ io.Writer) int {
		io.WriteString(out, `{"state":"`+state+`"}`+"\n")
		return 0
	})
	e.forward = func(host string, port uint32) (net.Conn, error) {
		if state != "running" {
			return nil, errors.New("only to port 22 of a running sandbox of yours, by its name")
		}
		return net.Dial("tcp", sb.addr)
	}
	h := newHome(t, e)
	short, err := os.MkdirTemp("/tmp", "trajrl-cm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ps, _ := filepath.Glob(filepath.Join(short, "cm", "*"))
		for _, p := range ps {
			exec.Command("ssh", "-o", `ControlPath="`+p+`"`, "-O", "exit", "web").Run()
		}
		os.RemoveAll(short)
	})
	os.RemoveAll(short)
	if err := os.Rename(h.trajrl, short); err != nil {
		t.Fatal(err)
	}
	h.trajrl = short
	t.Setenv("TRAJRL_DIR", short)
	putRecord(t, ownerkey.Record{ID: idA, Name: "web", SSHHostKey: sb.key, Policy: "img"})
	return h, sb, e
}

func startTrajrl(t *testing.T, pgid bool, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	cmd := &exec.Cmd{Path: self, Args: append([]string{"trajrl"}, args...), Env: append(os.Environ(), "TRAJRL_TEST_MAIN=1"), Stderr: &errb}
	if pgid {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, &errb
}

func bigFile(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "big")
	b := make([]byte, 3<<20)
	rand.Read(b)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSharedConnectionOutlivesFirstCommandsGroup(t *testing.T) {
	h, _, e := sharedHome(t, "running")
	first, errb := startTrajrl(t, true, "exec", "web", "--", "true")
	if err := first.Wait(); err != nil {
		t.Fatalf("the first command: %v %s", err, errb)
	}
	local := bigFile(t, h.dir)
	remote := filepath.Join(h.dir, "remote")
	cp, cperr := startTrajrl(t, false, "cp", local, "web:"+remote)
	time.Sleep(1500 * time.Millisecond)
	syscall.Kill(-first.Process.Pid, syscall.SIGTERM)
	if err := cp.Wait(); err != nil {
		t.Fatalf("cp over the connection the first command opened, after the first command's process group was signalled: %v\n%s", err, cperr)
	}
	a, _ := os.ReadFile(local)
	b, _ := os.ReadFile(remote)
	if !bytes.Equal(a, b) {
		t.Fatalf("the copy differs: %d bytes, not %d", len(b), len(a))
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.jumps) != 1 {
		t.Errorf("cp made a connection of its own: %d jumps, not the first command's one", len(e.jumps))
	}
}

func TestSharedConnectionStartedAtOnce(t *testing.T) {
	_, _, e := sharedHome(t, "running")
	var cmds []*exec.Cmd
	var errs []*bytes.Buffer
	for range 6 {
		c, eb := startTrajrl(t, false, "exec", "web", "--", "echo", "hi")
		cmds, errs = append(cmds, c), append(errs, eb)
	}
	for i, c := range cmds {
		if err := c.Wait(); err != nil {
			t.Errorf("exec %d: %v %s", i, err, errs[i])
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.jumps) != 1 {
		t.Errorf("%d commands started at once made %d connections, not one shared", len(cmds), len(e.jumps))
	}
}

func TestSharedConnectionRefusedSaysWhy(t *testing.T) {
	sharedHome(t, "stopped")
	cmd, errb := startTrajrl(t, false, "exec", "web", "--", "true")
	err := cmd.Wait()
	if err == nil || !strings.Contains(errb.String(), "web is stopped: run trajrl start web") {
		t.Fatalf("exec of a sandbox the entry point does not carry: %v\n%s", err, errb)
	}
}

func TestSharedConnectionCutSaysWhy(t *testing.T) {
	h, sb, _ := sharedHome(t, "running")
	local := bigFile(t, h.dir)
	remote := filepath.Join(h.dir, "remote")
	cp, cperr := startTrajrl(t, false, "cp", local, "web:"+remote)
	time.Sleep(1500 * time.Millisecond)
	sb.cut()
	err := cp.Wait()
	t.Logf("%v\n%s", err, cperr)
	if err == nil {
		t.Fatal("cp went on after the sandbox's side was cut")
	}
	if !strings.Contains(cperr.String(), "trajrl proxy: web.sbx.example:22: the far side ended the connection while ssh was still sending") {
		t.Errorf("a connection the far side cut is said as: %s", cperr)
	}
	var left []string
	for range 50 {
		left, _ = filepath.Glob(filepath.Join(h.dir, ".trajrl-cp-*"))
		if len(left) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(left) != 0 {
		t.Errorf("a cut upload left %q", left)
	}
	if b, err := os.ReadFile(remote); err == nil {
		if a, _ := os.ReadFile(local); !bytes.Equal(a, b) {
			t.Errorf("a cut upload left %s with %d bytes of %d", remote, len(b), len(a))
		}
	}
}

func ourSSH(pid int) int {
	ps, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, p := range ps {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 || !strings.HasSuffix(s[:i], "(ssh") {
			continue
		}
		if f := strings.Fields(s[i+2:]); len(f) < 2 || f[1] != strconv.Itoa(pid) {
			continue
		}
		args, _ := os.ReadFile(filepath.Join(filepath.Dir(p), "cmdline"))
		if bytes.Contains(args, []byte("\x00-T\x00")) {
			n, _ := strconv.Atoi(strings.Fields(s)[0])
			return n
		}
	}
	return 0
}

func TestKilledSSHIsNotAnExitStatus(t *testing.T) {
	h, _, _ := sharedHome(t, "running")
	fifo := filepath.Join(h.dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
			time.Sleep(100 * time.Millisecond)
			f.Close()
		}
	})
	local := filepath.Join(h.dir, "local")
	for _, args := range [][]string{
		{"exec", "web", "--", "sleep", "10"},
		{"exec", "--json", "web", "--", "sleep", "10"},
		{"cp", "web:" + fifo, local},
	} {
		self, _ := os.Executable()
		var out, errb bytes.Buffer
		cmd := &exec.Cmd{Path: self, Args: append([]string{"trajrl"}, args...), Env: append(os.Environ(), "TRAJRL_TEST_MAIN=1"), Stdout: &out, Stderr: &errb}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var ssh int
		for range 400 {
			if ssh = ourSSH(cmd.Process.Pid); ssh != 0 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if ssh == 0 {
			t.Fatalf("%v: no ssh started", args)
		}
		time.Sleep(500 * time.Millisecond)
		syscall.Kill(ssh, syscall.SIGKILL)
		err := cmd.Wait()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		if code != 255 || !strings.Contains(errb.String(), "ssh to web was killed before it got the exit status") || strings.Contains(out.String(), "exit_code") {
			t.Errorf("%v with its ssh killed: exit %d, stdout %q, stderr %q", args, code, out.String(), errb.String())
		}
	}
	if _, err := os.Stat(local); err == nil {
		t.Errorf("cp whose ssh was killed wrote %s", local)
	}
}

func TestInterruptedDownloadLeavesNothing(t *testing.T) {
	h, _, _ := sharedHome(t, "running")
	fifo := filepath.Join(h.dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(h.dir, "local")
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		cmd, errb := startTrajrl(t, false, "cp", "web:"+fifo, local)
		w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(make([]byte, 1<<20))
		var part []string
		for range 400 {
			if part, _ = filepath.Glob(filepath.Join(h.dir, ".trajrl-cp-*")); len(part) > 0 {
				if st, err := os.Stat(part[0]); err == nil && st.Size() == 1<<20 {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		cmd.Process.Signal(sig)
		err = cmd.Wait()
		w.Close()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != sig {
			t.Errorf("cp interrupted by %v: %v, not ended by the signal\n%s", sig, err, errb)
		}
		left, _ := filepath.Glob(filepath.Join(h.dir, ".trajrl-cp-*"))
		if _, err := os.Stat(local); err == nil || len(left) > 0 {
			t.Errorf("cp interrupted by %v left %q (and %s: %v)", sig, left, local, err)
		}
		for _, l := range left {
			os.Remove(l)
		}
	}
}

func TestCopyLongestNames(t *testing.T) {
	h, _, _ := sharedHome(t, "running")
	src := filepath.Join(h.dir, "src")
	os.WriteFile(src, []byte("data"), 0o644)
	for _, n := range []int{240, 241, 242, 255} {
		in := filepath.Join(h.dir, strings.Repeat("i", n))
		far := filepath.Join(h.dir, strings.Repeat("f", n))
		out := filepath.Join(h.dir, strings.Repeat("o", n))
		os.WriteFile(far, []byte("far"), 0o644)
		for _, c := range []struct {
			dir, to, want string
			args          []string
		}{
			{"in", in, "data", []string{"cp", src, "web:" + in}},
			{"out", out, "far", []string{"cp", "web:" + far, out}},
		} {
			cmd, errb := startTrajrl(t, false, c.args...)
			err := cmd.Wait()
			if b, _ := os.ReadFile(c.to); err != nil || string(b) != c.want {
				t.Errorf("cp %s to a %d-byte name: %v, %q\n%.120s", c.dir, n, err, b, errb)
			}
		}
	}
	if left, _ := filepath.Glob(filepath.Join(h.dir, ".*")); len(left) > 0 {
		t.Errorf("left %q", left)
	}
}

func TestCopiedOutFileMode(t *testing.T) {
	h, _, _ := sharedHome(t, "running")
	defer syscall.Umask(syscall.Umask(0o027))
	for _, c := range []struct {
		src, old, want os.FileMode
	}{
		{0o755, 0, 0o750},
		{0o600, 0, 0o600},
		{0o640, 0, 0o640},
		{0o600, 0o644, 0o644},
		{0o755, 0o600, 0o600},
	} {
		remote := filepath.Join(h.dir, "remote")
		local := filepath.Join(h.dir, "local")
		os.Remove(local)
		os.WriteFile(remote, []byte("data"), 0)
		os.Chmod(remote, c.src)
		if c.old != 0 {
			os.WriteFile(local, []byte("old"), 0)
			os.Chmod(local, c.old)
		}
		cmd, errb := startTrajrl(t, false, "cp", "web:"+remote, local)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("cp out: %v\n%s", err, errb)
		}
		st, err := os.Stat(local)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(local); string(b) != "data" || st.Mode().Perm() != c.want {
			t.Errorf("a %04o file copied out over %04o (umask 027) is %04o with %q, not %04o", c.src, c.old, st.Mode().Perm(), b, c.want)
		}
	}
	empty := filepath.Join(h.dir, "empty")
	os.WriteFile(empty, nil, 0o644)
	for _, f := range []string{empty, filepath.Join(h.dir, "remote")} {
		self, _ := os.Executable()
		var out, errb bytes.Buffer
		cmd := &exec.Cmd{Path: self, Args: []string{"trajrl", "cp", "web:" + f, "-"}, Env: append(os.Environ(), "TRAJRL_TEST_MAIN=1"), Stdout: &out, Stderr: &errb}
		if err := cmd.Run(); err != nil {
			t.Fatalf("cp out to stdout: %v\n%s", err, &errb)
		}
		if b, _ := os.ReadFile(f); !bytes.Equal(out.Bytes(), b) {
			t.Errorf("cp %s to stdout printed %q, not %q", f, out.Bytes(), b)
		}
	}
}

func TestStalledSharedConnectionStartHoldsNoOneUp(t *testing.T) {
	_, sb, e := sharedHome(t, "running")
	var once sync.Once
	e.forward = func(string, uint32) (net.Conn, error) {
		stalled := false
		once.Do(func() { stalled = true })
		if !stalled {
			return net.Dial("tcp", sb.addr)
		}
		a, b := net.Pipe()
		go func() {
			io.WriteString(b, "SSH-2.0-OpenSSH_9.6\r\n")
			io.Copy(io.Discard, b)
		}()
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	first, _ := startTrajrl(t, false, "exec", "web", "--", "echo", "first")
	defer first.Wait()
	defer first.Process.Kill()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		e.mu.Lock()
		n := len(e.jumps)
		e.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the first exec did not reach the sandbox")
		}
	}
	time.Sleep(time.Second)
	second, serr := startTrajrl(t, false, "exec", "web", "--", "echo", "second")
	secondBegan := time.Now()
	secondDone := make(chan error, 1)
	go func() { secondDone <- second.Wait() }()
	select {
	case err := <-secondDone:
		t.Logf("the second exec ended after %s: %v %q", time.Since(secondBegan).Round(time.Millisecond), err, serr)
		if err != nil {
			t.Errorf("the second exec while the first's connection stalls: %v\n%s", err, serr)
		}
	case <-time.After(20 * time.Second):
		t.Errorf("the second exec still waits %s after it began, behind the first's stalled connection", time.Since(secondBegan).Round(time.Second))
		second.Process.Kill()
		<-secondDone
	}
}

type freezer struct{ frozen atomic.Bool }

func (f *freezer) relay(dst, src net.Conn) {
	b := make([]byte, 32<<10)
	for {
		n, err := src.Read(b)
		for f.frozen.Load() {
			time.Sleep(20 * time.Millisecond)
		}
		if n > 0 {
			dst.Write(b[:n])
		}
		if err != nil {
			dst.Close()
			return
		}
	}
}

func frozenHome(t *testing.T) (*home, func() *freezer) {
	h, sb, e := sharedHome(t, "running")
	var links []*freezer
	var mu sync.Mutex
	e.mu.Lock()
	defer e.mu.Unlock()
	e.forward = func(string, uint32) (net.Conn, error) {
		c, err := net.Dial("tcp", sb.addr)
		if err != nil {
			return nil, err
		}
		a, b := net.Pipe()
		f := &freezer{}
		mu.Lock()
		links = append(links, f)
		mu.Unlock()
		go f.relay(c, b)
		go f.relay(b, c)
		return a, nil
	}
	return h, func() *freezer {
		mu.Lock()
		defer mu.Unlock()
		return links[0]
	}
}

func TestDeadSharedConnectionGivesWayToAFreshOne(t *testing.T) {
	h, master := frozenHome(t)
	if first, errb := startTrajrl(t, false, "exec", "web", "--", "true"); first.Wait() != nil {
		t.Fatalf("the first command: %s", errb)
	}
	master().frozen.Store(true)
	count := filepath.Join(h.dir, "count")
	local := bigFile(t, h.dir)
	remote := filepath.Join(h.dir, "remote")
	for _, args := range [][]string{
		{"exec", "web", "--", "sh", "-c", "echo x >> " + count},
		{"cp", local, "web:" + remote},
		{"exec", "web", "--", "sh", "-c", "echo x >> " + count},
	} {
		began := time.Now()
		cmd, errb := startTrajrl(t, false, args...)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%s on a dead shared connection: %v %s", args[0], err, errb)
		}
		if took := time.Since(began); took > 2*muxOpenWait {
			t.Fatalf("%s took %s", args[0], took)
		}
	}
	master().frozen.Store(false)
	time.Sleep(2 * time.Second)
	if b, _ := os.ReadFile(count); string(b) != "x\nx\n" {
		t.Fatalf("two commands ran %d times", bytes.Count(b, []byte("x")))
	}
	a, _ := os.ReadFile(local)
	b, _ := os.ReadFile(remote)
	if !bytes.Equal(a, b) {
		t.Fatalf("the copy differs: %d bytes, not %d", len(b), len(a))
	}
}

func TestSlowSharedConnectionKeepsItsSessions(t *testing.T) {
	h, link := frozenHome(t)
	if first, errb := startTrajrl(t, false, "exec", "web", "--", "true"); first.Wait() != nil {
		t.Fatalf("the first command: %s", errb)
	}
	self, _ := os.Executable()
	var longOut, longErr bytes.Buffer
	long := &exec.Cmd{Path: self, Args: []string{"trajrl", "exec", "web", "--", "sh", "-c", "sleep 9; echo long"}, Env: append(os.Environ(), "TRAJRL_TEST_MAIN=1"), Stdout: &longOut, Stderr: &longErr}
	if err := long.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	master := link()
	master.frozen.Store(true)
	thaw := time.AfterFunc(7*time.Second, func() { master.frozen.Store(false) })
	defer thaw.Stop()
	count := filepath.Join(h.dir, "count")
	began := time.Now()
	once, onceErr := startTrajrl(t, false, "exec", "web", "--", "sh", "-c", "echo x >> "+count)
	if err := once.Wait(); err != nil {
		t.Fatalf("the command on a stalled shared connection: %v %s", err, onceErr)
	}
	if took := time.Since(began); took > 2*muxOpenWait {
		t.Fatalf("the command took %s", took)
	}
	if err := long.Wait(); err != nil || longOut.String() != "long\n" {
		t.Fatalf("the session already on the slow shared connection: %v %q %s", err, longOut.String(), longErr.String())
	}
	time.Sleep(2 * time.Second)
	if b, _ := os.ReadFile(count); string(b) != "x\n" {
		t.Fatalf("the command ran %d times", bytes.Count(b, []byte("x")))
	}
}
