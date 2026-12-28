package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// However GitHub and the mirror fail, the program is the new release if either
// of them gave it whole, and otherwise as it was, with nothing left beside it.
func TestPBTAnUpdateNeedsOneGoodSource(t *testing.T) {
	was, least, mirror := stalled, slowest, releaseMirror
	stalled, slowest = 150*time.Millisecond, 1
	t.Cleanup(func() { stalled, slowest, releaseMirror = was, least, mirror })
	t.Setenv("TRAJRL_BASE_URL", "")
	body := []byte(strings.Repeat("the new release ", 5000))
	sums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(body), releaseAsset())
	type trouble struct{ fault, at string }
	troubles := []trouble{{}, {"other bytes", "trajrl-"}, {"stalls", "trajrl-"}, {"silent", ""}, {}}
	for _, f := range []string{"closed", "silent", "cut", "stalls", "other bytes", "missing"} {
		troubles = append(troubles, trouble{f, ""}, trouble{f, "SHA256SUMS"}, trouble{f, "trajrl-"})
	}
	release := make(chan struct{})
	defer close(release)
	var fault, faultAt string
	serve := func(name string, w http.ResponseWriter) {
		b := body
		if strings.HasPrefix(name, "SHA256SUMS") {
			b = sums
		}
		f := fault
		if !strings.HasPrefix(name, faultAt) {
			f = ""
		}
		switch f {
		case "closed":
			panic(http.ErrAbortHandler)
		case "silent":
			<-release
		case "missing":
			w.WriteHeader(http.StatusNotFound)
		case "cut", "stalls":
			w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			w.Write(b[:len(b)/2])
			w.(http.Flusher).Flush()
			if f == "stalls" {
				<-release
			}
			panic(http.ErrAbortHandler)
		case "other bytes":
			w.Write([]byte(strings.Replace(string(b), string(b[3]), "#", 1)))
		default:
			w.Write(b)
		}
	}
	var faultHub, faultMirror, atHub, atMirror string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		switch {
		case r.URL.Path == "/hub/v9.9.9/"+name && !strings.HasSuffix(name, ".bin"):
			fault, faultAt = faultHub, atHub
		case r.URL.Path == "/mirror/v9.9.9/"+name && strings.HasSuffix(name, ".bin"):
			fault, faultAt = faultMirror, atMirror
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		serve(name, w)
	}))
	srv.Config.ErrorLog = nil
	srv.Start()
	releaseMirror = srv.URL + "/mirror"
	rapid.Check(t, func(rt *rapid.T) {
		hub, mir := rapid.SampledFrom(troubles).Draw(rt, "GitHub"), rapid.SampledFrom(troubles).Draw(rt, "mirror")
		faultHub, atHub, faultMirror, atMirror = hub.fault, hub.at, mir.fault, mir.at
		only := rapid.SampledFrom([]string{"", "", "", srv.URL + "/hub/v9.9.9"}).Draw(rt, "TRAJRL_BASE_URL")
		os.Setenv("TRAJRL_BASE_URL", only)
		dir := t.TempDir()
		exe := filepath.Join(dir, "trajrl")
		if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
			rt.Fatal(err)
		}
		cut, running := filepath.Join(dir, ".trajrl.new.1"), filepath.Join(dir, ".trajrl.new.2")
		for f, age := range map[string]time.Duration{cut: 2 * time.Hour, running: time.Minute} {
			os.WriteFile(f, nil, 0o600)
			os.Chtimes(f, time.Now(), time.Now().Add(-age))
		}
		start := time.Now()
		err := updateTo(exe, "9.9.9", srv.URL+"/hub/v9.9.9/", 5*time.Second)
		good := faultHub == "" || faultMirror == "" && only == ""
		got, _ := os.ReadFile(exe)
		if good != (err == nil) || good && string(got) != string(body) || !good && string(got) != "old" {
			rt.Fatalf("GitHub %q at %q, mirror %q at %q, only %q: %v; the program is %.20q", faultHub, atHub, faultMirror, atMirror, only, err, got)
		}
		if took := time.Since(start); took > 3*time.Second {
			rt.Fatalf("a source that stalls held it for %v", took)
		}
		if es, _ := os.ReadDir(dir); len(es) != 2 || es[0].Name() != filepath.Base(running) {
			rt.Fatalf("left behind: %v", es)
		}
		if err != nil && (len(err.Error()) > 700 || strings.Contains(err.Error(), "context")) {
			rt.Fatalf("it says: %v", err)
		}
	})
}

// A source that keeps sending is not left for the other one, and both together
// have the one time limit.
func TestPBTASlowUpdateKeepsToItsLimit(t *testing.T) {
	was, least, mirror := stalled, slowest, releaseMirror
	stalled, slowest = 300*time.Millisecond, 1
	t.Cleanup(func() { stalled, slowest, releaseMirror = was, least, mirror })
	t.Setenv("TRAJRL_BASE_URL", "")
	body := []byte(strings.Repeat("x", 100))
	var asked, pieces int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "SHA256SUMS") {
			fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(body), releaseAsset())
			return
		}
		asked++
		for i := range pieces {
			w.Write(body[i*len(body)/pieces : (i+1)*len(body)/pieces])
			w.(http.Flusher).Flush()
			time.Sleep(25 * time.Millisecond)
		}
	}))
	defer srv.Close()
	releaseMirror = srv.URL + "/mirror"
	for range 6 {
		pieces, asked = 1+rapid.IntRange(0, 47).Example(int(time.Now().UnixNano())), 0
		exe := filepath.Join(t.TempDir(), "trajrl")
		os.WriteFile(exe, []byte("old"), 0o755)
		start := time.Now()
		err := updateTo(exe, "9.9.9", srv.URL+"/hub/v9.9.9/", 600*time.Millisecond)
		took, need := time.Since(start), time.Duration(pieces)*25*time.Millisecond
		if asked != 1 || took > 1200*time.Millisecond || need < 300*time.Millisecond && err != nil || need > 900*time.Millisecond && err == nil {
			t.Fatalf("%d pieces, %v: asked %d times in %v: %v", pieces, need, asked, took, err)
		}
	}
}
