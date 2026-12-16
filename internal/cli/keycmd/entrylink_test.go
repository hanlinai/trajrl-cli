package keycmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hanlinai/trajrl-cli/internal/userverify"
)

type handoverEntry struct {
	t       *testing.T
	addr    string
	cfg     *ssh.ServerConfig
	td      string
	mu      sync.Mutex
	gen     int
	served  time.Time
	cutWait bool
	execs   []string
}

func signer(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tdServer(t *testing.T) (addr, hostKey string) {
	s := signer(t)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if sc, chans, reqs, err := ssh.NewServerConn(c, cfg); err == nil {
					go ssh.DiscardRequests(reqs)
					for nc := range chans {
						nc.Reject(ssh.Prohibited, "no")
					}
					sc.Close()
				}
			}()
		}
	}()
	return l.Addr().String(), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

func (h *handoverEntry) listen(gen int) {
	l, err := net.Listen("tcp", h.addr)
	if err != nil {
		h.t.Error(err)
		return
	}
	h.mu.Lock()
	h.gen, h.served = gen, time.Now()
	h.mu.Unlock()
	h.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go h.serve(gen, l, c)
		}
	}()
}

func (h *handoverEntry) serve(gen int, l net.Listener, c net.Conn) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, h.cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	exit := func(ch ssh.Channel, code uint32) {
		ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, code))
		ch.Close()
	}
	for nc := range chans {
		if nc.ChannelType() == "direct-tcpip" {
			up, err := net.Dial("tcp", h.td)
			if err != nil {
				nc.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, r, _ := nc.Accept()
			go ssh.DiscardRequests(r)
			go func() { io.Copy(up, ch); up.Close() }()
			go func() { io.Copy(ch, up); ch.Close() }()
			continue
		}
		ch, r, _ := nc.Accept()
		go func() {
			for req := range r {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var p struct{ Cmd string }
				ssh.Unmarshal(req.Payload, &p)
				req.Reply(true, nil)
				h.mu.Lock()
				h.execs = append(h.execs, fmt.Sprintf("%d: %s", gen, strings.Join(strings.Fields(p.Cmd)[:2], " ")))
				cut := h.cutWait
				h.mu.Unlock()
				switch {
				case gen == 1 && strings.HasPrefix(p.Cmd, "show "):
					io.WriteString(ch, `{"name":"web","state":"starting"}`+"\n")
					exit(ch, 0)
				case gen == 1 && strings.HasPrefix(p.Cmd, "wait ") && cut:
					time.Sleep(300 * time.Millisecond)
					l.Close()
					sc.Close()
					time.AfterFunc(time.Second, func() { h.listen(2) })
				case gen == 1 && strings.HasPrefix(p.Cmd, "wait "):
					time.Sleep(300 * time.Millisecond)
					l.Close()
					fmt.Fprintln(ch.Stderr(), "wait: this process has handed the state over: the service is restarting; connect again")
					exit(ch, 1)
					time.Sleep(100 * time.Millisecond)
					sc.Close()
					time.AfterFunc(time.Second, func() { h.listen(2) })
				default:
					io.WriteString(ch, `{"name":"web","state":"running"}`+"\n")
					exit(ch, 0)
				}
			}
		}()
	}
}

func handover(t *testing.T, cut bool) (*handoverEntry, *entryLink, string) {
	t.Helper()
	td, hostKey := tdServer(t)
	s := signer(t)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(s)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h := &handoverEntry{t: t, addr: addr, cfg: cfg, td: td, cutWait: cut}
	h.listen(1)
	key := string(ssh.MarshalAuthorizedKey(s.PublicKey()))
	auth := []ssh.AuthMethod{ssh.PublicKeys(signer(t))}
	dial := func() (*ssh.Client, error) { return userverify.DialEntryBy(addr, key, auth, time.Now().Add(relinkFor)) }
	c, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	link := &entryLink{c: c, dial: dial}
	t.Cleanup(link.Close)
	return h, link, hostKey
}

func TestAwaitRunningGoesOnAfterTheEntryPointHandsOver(t *testing.T) {
	for _, cut := range []bool{false, true} {
		h, link, hostKey := handover(t, cut)
		v, err := awaitRunning(link, "web", hostKey, "", 30*time.Second, io.Discard, nil)
		took := time.Now()
		h.mu.Lock()
		served, execs, gen := h.served, h.execs, h.gen
		h.mu.Unlock()
		t.Logf("cut %v: running %s after the next process took the port; the entry point saw %q", cut, took.Sub(served).Round(time.Millisecond), execs)
		if err != nil || v == nil || v.State != "running" {
			t.Fatalf("cut %v: %v %+v, the entry point saw %q", cut, err, v, execs)
		}
		if gen != 2 || took.Sub(served) > 3*time.Second {
			t.Fatalf("cut %v: running %s after the next process took the port (generation %d), the entry point saw %q", cut, took.Sub(served), gen, execs)
		}
	}
}
