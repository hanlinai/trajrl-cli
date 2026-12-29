package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/userverify"
)

// dialEntry logs in to the configured entry point, its key pinned, with
// the configured SSH key or the SSH agent. A connection the entry point
// closed at the handshake is tried again until by
// (userverify.DialEntryBy).
func dialEntry(c *config, by time.Time) (*ssh.Client, error) {
	if c.Entry == "" || c.EntryKey == "" {
		_, err := loadConfig()
		if err == nil {
			err = fmt.Errorf("%s names no entry point: run %s setup again", configPath(), prog)
		}
		return nil, err
	}
	if cred, _ := activeCredentials(); cred != nil {
		return userverify.DialEntryBy(c.Entry, c.EntryKey, nil, by)
	}
	file, locked := c.identityFile()
	if file == "" && !userverify.AgentHasKeys() {
		return nil, noKey(locked)
	}
	id, err := userverify.LoadIdentity(file)
	if err != nil {
		return nil, err
	}
	return userverify.DialEntryBy(c.Entry, c.EntryKey, id.Auth, by)
}

const earlyTries = 5

func earlyPause(try int) {
	time.Sleep(time.Duration(rand.Int64N(int64(200 * time.Millisecond << try))))
}

// forward runs one command at the entry point as the owner's ssh would
// without a terminal: the words joined by one space, stdin given to it,
// its stdout and stderr as they come. It returns the command's exit
// status, or 255 if it has none (the entry point not reached, the session
// cut). A command the entry point refused is tried again for up to
// ownerkey.LimitedWaitMax (forwardBy).
func forward(c *config, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return forwardBy(c, args, time.Now().Add(ownerkey.LimitedWaitMax), stdin, stdout, stderr)
}

// forwardBy is forward that tries a command the entry point refused again
// until by: refused for the command budget, after the wait it names; its
// connection closed at the handshake, with backoff (dialEntry). Neither
// ran anything. A command that was given any of stdin is not tried again,
// and what a refused try said is not shown.
func forwardBy(c *config, args []string, by time.Time, stdin io.Reader, stdout, stderr io.Writer) int {
	var in *sharedInput
	if stdin != nil {
		in = &sharedInput{r: stdin, ch: make(chan []byte)}
	}
	for {
		held := &heldRefusal{w: stderr}
		code, given := forwardOnce(c, args, by, in, stdout, held)
		again, limited := ownerkey.LimitedWait(code, held.said())
		if code == 1 && strings.HasPrefix(held.said(), restartText) {
			again, limited = time.Second, true
		}
		if !limited || given || time.Now().Add(again).After(by) {
			held.flush()
			return code
		}
		if k, ok := stderr.(*lockedBuffer); ok {
			k.keepRefusal(held.said())
		}
		time.Sleep(again)
	}
}

func forwardOnce(c *config, args []string, by time.Time, in *sharedInput, stdout, stderr io.Writer) (code int, given bool) {
	client, err := dialEntry(c, by)
	if err != nil {
		clierr.Write(stderr, prog, jsonMode, clierr.Transport, err.Error())
		return clierr.Transport, false
	}
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		clierr.Write(stderr, prog, jsonMode, clierr.Transport, err.Error())
		return clierr.Transport, false
	}
	defer s.Close()
	s.Stdout, s.Stderr = stdout, stderr
	if in != nil {
		t := &tryInput{in: in, end: make(chan struct{})}
		defer func() { given = t.stop() }()
		s.Stdin = t
	}
	err = s.Run(strings.Join(args, " "))
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return 0, false
	case errors.As(err, &exit):
		return exit.ExitStatus(), false
	}
	clierr.Write(stderr, prog, jsonMode, clierr.Transport, "the entry point: "+err.Error())
	return clierr.Transport, false
}

// sharedInput is the owner's stdin given to one try of a command after
// another: one goroutine reads it, so a try that ended keeps none of it
// (an ssh session's own reader of a terminal would take the next line).
type sharedInput struct {
	r    io.Reader
	once sync.Once
	ch   chan []byte
	err  error
	back []byte
}

func (s *sharedInput) pump() {
	for {
		b := make([]byte, 32<<10)
		n, err := s.r.Read(b)
		if n > 0 {
			s.ch <- b[:n]
		}
		if err != nil {
			s.err = err
			close(s.ch)
			return
		}
	}
}

// tryInput is one try's share of a sharedInput: what it reads, until the
// try ends; given tells whether it read anything.
type tryInput struct {
	in    *sharedInput
	end   chan struct{}
	mu    sync.Mutex
	rest  []byte
	given bool
}

func (t *tryInput) stop() bool {
	close(t.end)
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.given
}

func (t *tryInput) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.rest) == 0 {
		select {
		case <-t.end:
			return 0, io.EOF
		default:
		}
		if b := t.in.back; b != nil {
			t.in.back = nil
			t.rest = b
		} else {
			t.in.once.Do(func() { go t.in.pump() })
			select {
			case b, ok := <-t.in.ch:
				if !ok {
					return 0, t.in.err
				}
				select {
				case <-t.end:
					t.in.back = b
					return 0, io.EOF
				default:
				}
				t.rest = b
			case <-t.end:
				return 0, io.EOF
			}
		}
		t.given = true
	}
	n := copy(p, t.rest)
	t.rest = t.rest[n:]
	return n, nil
}

// heldRefusal passes a command's stderr on, except the command budget's
// refusal, which it holds: shown only if the command is not tried again.
type heldRefusal struct {
	w       io.Writer
	mu      sync.Mutex
	all     []byte
	held    []byte
	passing bool
}

const refusalText = "too many commands in a short time"

const restartText = "the service is restarting; connect again"

func held(s, text string) bool { return strings.HasPrefix(s, text) || strings.HasPrefix(text, s) }

func (h *heldRefusal) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.all) < 4<<10 {
		h.all = append(h.all, p[:min(len(p), 4<<10-len(h.all))]...)
	}
	if h.passing {
		return h.w.Write(p)
	}
	h.held = append(h.held, p...)
	if s := string(h.held); !held(s, refusalText) && !held(s, restartText) {
		h.passing = true
		if _, err := h.w.Write(h.held); err != nil {
			return 0, err
		}
		h.held = nil
	}
	return len(p), nil
}

func (h *heldRefusal) said() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return string(h.all)
}

func (h *heldRefusal) flush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.held) > 0 {
		h.w.Write(h.held)
		h.held = nil
	}
}

// separators are the words a shell would have taken as the end of one
// command, typed on one line to trajrl as plain words.
var separators = map[string]bool{"/": true, ";": true, "&&": true, "|": true}

// freeText are the platform's commands that take free text, where a
// separator may be a word of it: "comment NAME TEXT...", "tag NAME TAG..."
// (a tag may be any word, "trajrl" or "new" too), "ssh-key add KEY ...
// COMMENT", "token new --label L".
var freeText = map[string]bool{"comment": true, "tag": true, "ssh-key": true, "token": true}

// severalCommands tells whether args, a command line for the entry point,
// is several commands typed on one line ("ls / trajrl whoami / trajrl
// doctor"), which the entry point would take as one. For a command that
// takes free text, only a separator followed by the word trajrl is; for
// any other, a lone separator is, and so is the word trajrl after the
// first followed by a command's name ("ls trajrl whoami": "show trajrl" or
// "rm trajrl --yes" name a sandbox called trajrl).
func severalCommands(args []string) bool {
	if len(args) == 0 {
		return false
	}
	free := freeText[args[0]]
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case separators[a] && (!free || slices.Contains(progNames, next)):
			return true
		case !free && i > 0 && slices.Contains(progNames, a) && isCommandWord(next):
			return true
		}
	}
	return false
}

// isCommandWord tells whether w is the first word of one of trajrl's own
// commands or of the platform's.
func isCommandWord(w string) bool {
	if w == "" {
		return false
	}
	if _, ok := handlers[w]; ok {
		return true
	}
	for _, g := range Platform {
		for _, c := range g.Commands {
			if first, _, _ := strings.Cut(c.Words, " "); first == w {
				return true
			}
		}
	}
	return false
}

// forwardCmd is a command of the entry point's, forwarded.
func forwardCmd(args []string) int {
	if len(args) == 0 {
		return fail(2, "usage: %s entry COMMAND [ARGS...]", prog)
	}
	c, err := loadConfig()
	if err != nil {
		return fail(255, "%v", err)
	}
	return forward(c, args, os.Stdin, os.Stdout, os.Stderr)
}

// entryOutput runs one command at the entry point with no input and
// returns what it printed; a status other than 0 is an error with what it
// said on stderr. Refused, it tries again (forward).
func entryOutput(c *config, args ...string) ([]byte, error) {
	var out bytes.Buffer
	var errb lockedBuffer
	code := forward(c, args, nil, &out, &errb)
	if code != 0 {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = fmt.Sprintf("exit status %d", code)
		}
		return out.Bytes(), fmt.Errorf("%s: %s", args[0], msg)
	}
	return out.Bytes(), nil
}

// errNoAnswer: the entry point did not answer in time.
var errNoAnswer = errors.New("no answer in time")

// entryOutputWithin is entryOutput that gives up after limit with
// errNoAnswer. said is what the entry point printed on stderr, either way.
// A command given up on is left to the end of the process.
func entryOutputWithin(c *config, limit time.Duration, args ...string) (out []byte, said string, err error) {
	var errb lockedBuffer
	type result struct {
		out  []byte
		code int
	}
	done := make(chan result, 1)
	go func() {
		var o bytes.Buffer
		code := forwardBy(c, args, time.Now().Add(limit), nil, &o, &errb)
		done <- result{o.Bytes(), code}
	}()
	select {
	case r := <-done:
		said = strings.TrimSpace(strings.ReplaceAll(errb.String(), "\r", ""))
		if r.code != 0 {
			msg := said
			if msg == "" {
				msg = fmt.Sprintf("exit status %d", r.code)
			}
			return r.out, said, fmt.Errorf("%s: %s", args[0], msg)
		}
		return r.out, said, nil
	case <-time.After(limit):
		said = strings.TrimSpace(strings.ReplaceAll(errb.String(), "\r", ""))
		if r := errb.lastRefusal(); r != "" {
			return nil, said, fmt.Errorf("%s: %s", args[0], r)
		}
		return nil, said, errNoAnswer
	}
}

// lockedBuffer is a bytes.Buffer written and read from two goroutines.
type lockedBuffer struct {
	mu      sync.Mutex
	b       bytes.Buffer
	refusal string
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuffer) keepRefusal(said string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refusal = strings.TrimSpace(strings.ReplaceAll(said, "\r", ""))
}

func (l *lockedBuffer) lastRefusal() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refusal
}
