package main

import (
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

type newPlatform struct {
	mu      sync.Mutex
	live    map[string]string
	request map[string]string
	cutNew  bool
	old     bool
	made    int
}

func (p *newPlatform) handle(cmd string, _ io.Reader, out, errw io.Writer) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := strings.Fields(cmd)
	if len(f) == 3 && f[0] == "show" && f[2] == "--json" && p.live[f[1]] != "" {
		fmt.Fprintf(out, `{"name":%q,"id":%q,"state":"starting","first_boot":true}`+"\n", f[1], p.live[f[1]])
		return 0
	}
	if len(f) >= 2 && f[0] == "rm" && p.live[f[1]] != "" {
		delete(p.live, f[1])
		delete(p.request, f[1])
		return 0
	}
	if len(f) < 2 || f[0] != "new" {
		fmt.Fprintln(errw, "no TD waiting")
		return 1
	}
	name, req := f[1], ""
	for i := 2; i+1 < len(f); i++ {
		if f[i] == "--request-id" {
			req = f[i+1]
		}
	}
	if req != "" && p.old {
		if p.cutNew {
			p.cutNew = false
			return -1
		}
		fmt.Fprintln(errw, "new: flag provided but not defined: -request-id")
		return 2
	}
	if _, ok := p.live[name]; ok {
		if req == "" || p.request[name] != req {
			fmt.Fprintf(errw, "new: sandbox %q: already exists\n", name)
			return 1
		}
	} else {
		p.made++
		p.live[name] = fmt.Sprintf("sbx-%016x", p.made)
		p.request[name] = req
	}
	if p.cutNew {
		p.cutNew = false
		return -1
	}
	fmt.Fprintf(out, "%s  waiting for its owner's key  (run on your own machine: trajrl unlock %s -first-boot)\n", name, name)
	return 0
}

func (p *newPlatform) set(fn func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fn()
}

var requestIDRe = regexp.MustCompile(`--request-id ([0-9a-f]{32,64})`)

func withoutRequestID(cmd string) string {
	return regexp.MustCompile(` --request-id [0-9a-f]{32,64}`).ReplaceAllString(cmd, "")
}

func sentSince(e *fakeEntry, from int) []string {
	execs, _ := e.seen()
	var out []string
	for _, x := range execs[from:] {
		if strings.HasPrefix(x, "new ") || strings.HasPrefix(x, "unlock ") {
			out = append(out, x)
		}
	}
	return out
}

func TestNewAfterALostAnswer(t *testing.T) {
	p := &newPlatform{live: map[string]string{}, request: map[string]string{}}
	e := newFakeEntry(t, p.handle)
	h := newHome(t, e)
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, h, "a passphrase of length"))

	p.set(func() { p.cutNew = true })
	execs, _ := e.seen()
	_, errs, _ := trajrl(t, "", "new", "web")
	sent := sentSince(e, len(execs))
	if len(sent) != 3 || !requestIDRe.MatchString(sent[0]) || sent[1] != sent[0] || sent[2] != "unlock web" {
		t.Fatalf("new web, its answer lost: sent %q\n%s", sent, errs)
	}
	req := requestIDRe.FindStringSubmatch(sent[0])[1]
	if !strings.Contains(errs, "the answer to new web was lost") {
		t.Errorf("stderr: %s", errs)
	}

	execs, _ = e.seen()
	trajrl(t, "", "new", "web")
	if sent := sentSince(e, len(execs)); len(sent) != 2 || sent[0] != "new web --request-id "+req || sent[1] != "unlock web" {
		t.Fatalf("new web again: sent %q", sent)
	}

	other := newHome(t, e)
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, other, "a passphrase of length"))
	execs, _ = e.seen()
	_, errs, code := trajrl(t, "", "new", "web")
	if sent := sentSince(e, len(execs)); code == 0 || len(sent) != 1 || strings.Contains(sent[0], req) || !strings.Contains(errs, "already exists") {
		t.Fatalf("new web from another machine: %d %q %s", code, sent, errs)
	}

	p.set(func() { p.old = true })
	execs, _ = e.seen()
	trajrl(t, "", "new", "api")
	if sent := sentSince(e, len(execs)); len(sent) != 3 || !requestIDRe.MatchString(sent[0]) || sent[1] != "new api" || sent[2] != "unlock api" {
		t.Fatalf("new api, a platform without request ids: sent %q", sent)
	}

	p.set(func() { p.cutNew = true })
	execs, _ = e.seen()
	_, errs, code = trajrl(t, "", "new", "db")
	if sent := sentSince(e, len(execs)); len(sent) != 4 || !requestIDRe.MatchString(sent[0]) || sent[1] != sent[0] || sent[2] != "new db" || sent[3] != "unlock db" {
		t.Fatalf("new db, a platform without request ids, its first answer lost: %d sent %q\n%s", code, sent, errs)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.made != 3 || p.request["web"] != req {
		t.Errorf("made %d, requests %v", p.made, p.request)
	}
}

func TestNewRequestIDFollowsOptionsAndRm(t *testing.T) {
	p := &newPlatform{live: map[string]string{}, request: map[string]string{}}
	e := newFakeEntry(t, p.handle)
	h := newHome(t, e)
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	t.Setenv("TRAJRL_PASSPHRASE_FILE", ownerKeyFile(t, h, "a passphrase of length"))

	execs, _ := e.seen()
	trajrl(t, "", "new", "web", "--size", "small")
	sent := sentSince(e, len(execs))
	if len(sent) != 2 || !requestIDRe.MatchString(sent[0]) {
		t.Fatalf("new web --size small: sent %q", sent)
	}
	small := requestIDRe.FindStringSubmatch(sent[0])[1]

	execs, _ = e.seen()
	_, errs, code := trajrl(t, "", "new", "web", "--size", "large")
	if sent := sentSince(e, len(execs)); code == 0 || len(sent) != 1 || strings.Contains(sent[0], small) || !strings.Contains(errs, "already exists") {
		t.Fatalf("new web --size large after --size small: %d %q %s", code, sent, errs)
	}

	execs, _ = e.seen()
	trajrl(t, "", "new", "web", "--size", "small")
	if sent := sentSince(e, len(execs)); len(sent) != 2 || sent[0] != "new web --request-id "+small+" --size small" {
		t.Fatalf("new web --size small again: sent %q", sent)
	}

	if _, errs, code := trajrl(t, "", "rm", "web", "--yes"); code != 0 {
		t.Fatalf("rm web: %d %s", code, errs)
	}
	execs, _ = e.seen()
	trajrl(t, "", "new", "web", "--size", "small")
	sent = sentSince(e, len(execs))
	if len(sent) != 2 || !requestIDRe.MatchString(sent[0]) || strings.Contains(sent[0], small) {
		t.Fatalf("new web after rm: sent %q", sent)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.made != 2 {
		t.Errorf("made %d", p.made)
	}
}
