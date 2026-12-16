package keycmd

import (
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

type entryLink struct {
	mu   sync.Mutex
	c    *ssh.Client
	dial func() (*ssh.Client, error)
}

const relinkTries = 3

var relinkFor = 2 * time.Minute

func linked(c *ssh.Client) *entryLink { return &entryLink{c: c} }

func (l *entryLink) client() *ssh.Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.c
}

func (l *entryLink) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.c.Close()
}

func relinkable(err error) bool {
	return err != nil && (ownerkey.NoAnswer(err) || strings.Contains(err.Error(), "the service is restarting"))
}

func (l *entryLink) again(used *ssh.Client, err error) bool {
	if !relinkable(err) || l.dial == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.c != used {
		return true
	}
	for end := time.Now().Add(relinkFor); ; time.Sleep(500 * time.Millisecond) {
		c, derr := l.dial()
		if derr == nil {
			l.c.Close()
			l.c = c
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

func (l *entryLink) do(f func(*ssh.Client) error) error {
	for try := 1; ; try++ {
		c := l.client()
		err := f(c)
		if try > relinkTries || !l.again(c, err) {
			return err
		}
	}
}

func (l *entryLink) run(args ...string) (out string, err error) {
	err = l.do(func(c *ssh.Client) (err error) {
		out, err = ownerkey.RunEntry(c, args)
		return err
	})
	return out, err
}
