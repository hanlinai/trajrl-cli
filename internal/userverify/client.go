package userverify

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// ClientPrefix starts the SSH identification string of every connection
// trajrl makes to the entry point. The entry point answers only clients
// that send it (sbxctl serve -ssh-clients trajrl, internal/control); that
// is a tidiness and UX gate, not a security boundary: keys and pinned host
// keys still decide access.
const ClientPrefix = "SSH-2.0-trajrl_"

var (
	versionMu     sync.Mutex
	clientVersion = ClientVersion("dev")
)

// ClientVersion is the SSH identification string for trajrl version v:
// ClientPrefix and v, with every character SSH does not allow in a
// software version (RFC 4253 4.2: printable US-ASCII, no space, no minus)
// replaced by '_'. "0.2.0" is SSH-2.0-trajrl_0.2.0.
func ClientVersion(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r > ' ' && r < 0x7f && r != '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		b.WriteString("unknown")
	}
	return ClientPrefix + b.String()
}

// SetVersion makes v (trajrl version's) the version DialEntry sends. The
// old programs (sbxkey, sbxverify, sbxapi) share DialEntry: they send
// ClientPrefix too, with "dev" unless their caller set one.
func SetVersion(v string) {
	versionMu.Lock()
	clientVersion = ClientVersion(v)
	versionMu.Unlock()
}

// sshClientVersion is the identification string DialEntry sends.
func sshClientVersion() string {
	versionMu.Lock()
	defer versionMu.Unlock()
	return clientVersion
}

var ErrClosedEarly = errors.New("closed before SSH began")

var ErrNotCarried = errors.New("the entry point did not carry")

var GreetingWait = 30 * time.Second

// Proxy carries one connection for ssh's ProxyCommand ("trajrl proxy %h
// %p"): a direct-tcpip channel through the entry point to host:port (the
// entry point takes NAME.DOMAIN, NAME, or NAME-OWNER for a sandbox shared
// with you, and port 22 only), then in to the channel and the channel to
// out, until both ends are done. Nothing but the channel's bytes is
// written to out.
func Proxy(entry *ssh.Client, host, port string, in io.Reader, out io.Writer) error {
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return fmt.Errorf("%q is not a port", port)
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("%q is not a host name", host)
	}
	conn, err := entry.Dial("tcp", host+":"+port)
	if err != nil {
		var oc *ssh.OpenChannelError
		if errors.As(err, &oc) {
			return fmt.Errorf("%w %s:%s: %s", ErrNotCarried, host, port, oc.Message)
		}
		return fmt.Errorf("the entry point did not carry %s:%s: %w", host, port, err)
	}
	defer conn.Close()
	late := time.AfterFunc(GreetingWait, func() { conn.Close() })
	silent := fmt.Errorf("%s:%s sent no SSH greeting within %s of the connection opening: the sandbox does not answer", host, port, GreetingWait)
	r := bufio.NewReader(conn)
	var hello, line []byte
	for !bytes.HasPrefix(line, []byte("SSH-")) {
		line, err = r.ReadBytes('\n')
		hello = append(hello, line...)
		if err != nil {
			if !late.Stop() {
				return silent
			}
			if s := strings.TrimSpace(string(hello)); s != "" {
				return fmt.Errorf("%s:%s: %w (it said %q)", host, port, ErrClosedEarly, s)
			}
			return fmt.Errorf("%s:%s: %w", host, port, ErrClosedEarly)
		}
	}
	if !late.Stop() {
		return silent
	}
	if _, err := out.Write(hello); err != nil {
		return err
	}
	start := time.Now()
	up := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, in)
		up <- err
		// ssh closed its side: say so, and keep reading what is still
		// on its way back.
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	got, err := io.Copy(out, r)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	select {
	case err := <-up:
		if err == nil {
			return nil
		}
	default:
	}
	return fmt.Errorf("%s:%s: the far side ended the connection while ssh was still sending, after %s and %d bytes received", host, port, time.Since(start).Round(time.Second), got+int64(len(hello)))
}
