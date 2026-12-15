package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
	"github.com/hanlinai/trajrl-cli/internal/sbxapi"
)

type rmPlatform struct {
	mu      sync.Mutex
	live    map[string]string
	cutRm   bool
	lsFails bool
	removed []string
}

func (p *rmPlatform) handle(cmd string, _ io.Reader, out, errw io.Writer) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := strings.Fields(cmd)
	switch {
	case cmd == "ls --json":
		if p.lsFails {
			fmt.Fprintln(errw, "ls: the platform is busy")
			return 1
		}
		type view struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		}
		all := []view{}
		for n, id := range p.live {
			all = append(all, view{n, id})
		}
		json.NewEncoder(out).Encode(all)
	case len(f) == 3 && f[0] == "show" && f[2] == "--json":
		id, ok := p.live[f[1]]
		if !ok {
			fmt.Fprintf(errw, "show: sandbox %q: not found\n", f[1])
			return 1
		}
		fmt.Fprintf(out, `{"name":%q,"id":%q,"state":"running"}`+"\n", f[1], id)
	case len(f) == 3 && f[0] == "rm" && f[2] == "--yes":
		id, ok := p.live[f[1]]
		if !ok {
			fmt.Fprintf(errw, "rm: sandbox %q: not found\n", f[1])
			return 1
		}
		delete(p.live, f[1])
		p.removed = append(p.removed, id)
		if p.cutRm {
			p.cutRm = false
			return -1
		}
		fmt.Fprintf(out, "%s removed\n", f[1])
	default:
		fmt.Fprintf(errw, "unexpected %q\n", cmd)
		return 2
	}
	return 0
}

func (p *rmPlatform) set(fn func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fn()
}

func (p *rmPlatform) at(name string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.live[name]
}

func pinned(t *testing.T, name, id string) {
	t.Helper()
	if err := sbxapi.RecordPin(sbxapi.DefaultPinFile(), sbxapi.Pin{Name: name, ID: id, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", Verified: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func hasPin(t *testing.T, id string) bool {
	t.Helper()
	ps, err := sbxapi.LoadPins(sbxapi.DefaultPinFile())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps.Sandboxes {
		if p.ID == id {
			return true
		}
	}
	return false
}

func TestRmAfterALostAnswer(t *testing.T) {
	const idC = "sbx-00000000000000c3"
	p := &rmPlatform{live: map[string]string{"web": idA, "db": idB}}
	e := newFakeEntry(t, p.handle)
	newHome(t, e)

	pinned(t, "web", idA)
	p.set(func() { p.cutRm = true })
	out, errs, code := trajrl(t, "", "rm", "web", "--yes")
	if code != 0 || hasPin(t, idA) || !strings.Contains(out, "web") {
		t.Fatalf("rm web, its answer lost after the platform removed it: %d %q %q, pin kept %v", code, out, errs, hasPin(t, idA))
	}

	pinned(t, "db", idB)
	p.set(func() { p.cutRm, p.lsFails = true, true })
	if _, _, code := trajrl(t, "", "rm", "db", "--yes"); code == 0 || !hasPin(t, idB) {
		t.Fatalf("rm db, its answer lost and the platform not asked again: %d, pin kept %v", code, hasPin(t, idB))
	}
	p.set(func() { p.lsFails = false })
	execs, _ := e.seen()
	before := len(execs)
	out, errs, code = trajrl(t, "", "rm", "db", "--yes")
	if code != 0 || hasPin(t, idB) || !strings.Contains(out, "db") {
		t.Fatalf("rm db again, already removed: %d %q %q, pin kept %v", code, out, errs, hasPin(t, idB))
	}
	execs, _ = e.seen()
	for _, x := range execs[before:] {
		if strings.HasPrefix(x, "rm ") {
			t.Errorf("rm of a sandbox already gone was sent to the platform: %q", x)
		}
	}

	pinned(t, "app", idA)
	p.set(func() { p.live["app"] = idC })
	out, errs, code = trajrl(t, "", "rm", "app", "--yes")
	if code == 0 || p.at("app") != idC || hasPin(t, idA) || !strings.Contains(errs, idC) {
		t.Fatalf("rm app, a name another sandbox took since: %d %q %q, live %s, old pin kept %v", code, out, errs, p.at("app"), hasPin(t, idA))
	}
	if out, errs, code := trajrl(t, "", "rm", "app", "--yes"); code != 0 || p.at("app") != "" {
		t.Fatalf("rm app again: %d %q %q", code, out, errs)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.removed) != 3 || p.removed[0] != idA || p.removed[1] != idB || p.removed[2] != idC {
		t.Errorf("removed at the platform: %v", p.removed)
	}
}

func TestRmANameWhoseSandboxWasRenamed(t *testing.T) {
	const idC = "sbx-00000000000000c3"
	p := &rmPlatform{live: map[string]string{"web2": idA, "web": idC}}
	e := newFakeEntry(t, p.handle)
	newHome(t, e)
	putRecord(t, ownerkey.Record{ID: idA, Name: "web"})
	pinned(t, "web", idA)

	out, errs, code := trajrl(t, "", "rm", "web", "--yes")
	if code == 0 || p.at("web") != idC || p.at("web2") != idA || !strings.Contains(errs, "trajrl rename web web2") || strings.Contains(errs, "run rm again") {
		t.Fatalf("rm web, its sandbox renamed web2 and web another: %d %q %q", code, out, errs)
	}
	if out, errs, code := trajrl(t, "", "rename", "-ssh-known-hosts", "none", "web", "web2"); code != 0 {
		t.Fatalf("rename web web2: %d %q %q", code, out, errs)
	}
	if st, _ := ownerState(); st.ByName("web2") == nil || st.ByName("web") != nil || recordedID("web") != "" || !hasPin(t, idA) {
		t.Fatalf("rename web web2 did not move the records to web2")
	}
	if out, errs, code := trajrl(t, "", "rm", "web", "--yes"); code != 0 || p.at("web") != "" || p.at("web2") != idA || !hasPin(t, idA) {
		t.Fatalf("rm web after the rename: %d %q %q", code, out, errs)
	}
}
