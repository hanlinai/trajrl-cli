package attest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func (s *slowPCS) count(u string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked[u]
}

// ownerVerify is one owner's verification, as one trajrl process makes it:
// its own cache, over the shared state directory (dir "" for none).
func ownerVerify(f *fakePKI, pol *Policy, rd [64]byte, quote []byte, dir string, up *slowPCS) (time.Duration, error) {
	v := f.verifier(pol)
	v.getter = up
	if dir != "" {
		v.getter, v.Collateral = nil, NewCollateralCacheIn(dir, up, time.Hour)
	}
	start := time.Now()
	_, err := v.Verify(context.Background(), quote, rd, hwSandboxID)
	return time.Since(start), err
}

func p50(d []time.Duration) time.Duration {
	slices.Sort(d)
	return d[len(d)/2]
}

// 60 creates at once from one machine, each its own process with its own
// cache: Intel is asked once per response, and the creates after them not
// at all.
func TestOwnerCreatesShareCollateral(t *testing.T) {
	raw, pol, rd := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	quote := f.quote(nil)
	urls := []string{f.urlTCB, f.urlQE, f.urlPckCRL, f.urlRootCRL}
	const n, rtt = 60, 300 * time.Millisecond
	run := func(dir string, up *slowPCS) []time.Duration {
		var took []time.Duration
		var mu sync.Mutex
		errs := concurrently(n, func() error {
			d, err := ownerVerify(f, pol, rd, quote, dir, up)
			mu.Lock()
			took = append(took, d)
			mu.Unlock()
			return err
		})
		for i, err := range errs {
			if err != nil {
				t.Fatalf("verification %d: %v", i, err)
			}
		}
		return took
	}

	none := &slowPCS{f: f, delay: rtt, asked: map[string]int{}}
	uncached := run("", none)
	dir := t.TempDir()
	up := &slowPCS{f: f, delay: rtt, asked: map[string]int{}}
	cold := run(dir, up)
	for _, u := range urls {
		if up.count(u) != 1 {
			t.Errorf("%s fetched %d times for %d creates, want 1", u, up.count(u), n)
		}
	}
	warm := run(dir, up)
	if up.total() != len(urls) {
		t.Errorf("%d requests after %d more creates within the refresh interval, want none new", up.total()-len(urls), n)
	}
	t.Logf("%d concurrent creates, Intel round trip %v: no cache %d requests, p50 %v; cold shared cache %d requests, p50 %v; warm %d requests, p50 %v",
		n, rtt, none.total(), p50(uncached), up.total(), p50(cold), 0, p50(warm))
}

// Within the refresh interval another process uses collateral on disk
// without asking Intel. Past it the owner never uses it: refused while Intel
// is down, fetched again once it is back.
func TestOwnerCollateralOnDisk(t *testing.T) {
	raw, pol, rd := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	f.tcbInfo["nextUpdate"] = hwTime.Add(3 * time.Hour).Format(time.RFC3339)
	quote := f.quote(nil)
	dir := t.TempDir()
	up := &slowPCS{f: f, asked: map[string]int{}}
	down := errors.New("PCS unreachable")
	verify := func(at time.Time) error {
		f.now = at
		_, err := ownerVerify(f, pol, rd, quote, dir, up)
		return err
	}

	if err := verify(hwTime); err != nil || up.total() != 4 {
		t.Fatalf("first create: %v, %d requests", err, up.total())
	}
	if err := verify(hwTime.Add(30 * time.Minute)); err != nil || up.total() != 4 {
		t.Fatalf("a later create within the refresh interval: %v, %d new requests", err, up.total()-4)
	}

	up.fail.Store(&down)
	if err := verify(hwTime.Add(59 * time.Minute)); err != nil || up.total() != 4 {
		t.Fatalf("within the refresh interval, Intel down: %v, %d new requests", err, up.total()-4)
	}
	for _, at := range []time.Duration{2 * time.Hour, 2*time.Hour + time.Minute, 4 * time.Hour} {
		if err := verify(hwTime.Add(at)); err == nil || !strings.Contains(err.Error(), "could not reach Intel PCS") {
			t.Fatalf("%v after the fetch, past the refresh interval, Intel down: %v, want refused", at, err)
		}
	}
	up.fail.Store(nil)
	f.tcbInfo["nextUpdate"] = hwTime.Add(30 * time.Hour).Format(time.RFC3339)
	before := up.count(f.urlTCB)
	if err := verify(hwTime.Add(4 * time.Hour)); err != nil {
		t.Fatalf("Intel back: %v", err)
	}
	if up.count(f.urlTCB) != before+1 {
		t.Errorf("stale TCB info was not fetched again: %d → %d", before, up.count(f.urlTCB))
	}

	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, p := range files {
		os.WriteFile(p, []byte(`{"url":"`), 0o600)
	}
	before = up.total()
	if err := verify(hwTime.Add(5 * time.Hour)); err != nil || up.total() != before+4 {
		t.Fatalf("over damaged files: %v, %d requests (want 4)", err, up.total()-before)
	}
	for _, p := range files {
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), `"fetched":"`+hwTime.Add(5*time.Hour).Format(time.RFC3339Nano), `"fetched":"2099-01-01T00:00:00Z`, 1)), 0o600)
	}
	before = up.total()
	if err := verify(hwTime.Add(5*time.Hour + time.Minute)); err != nil || up.total() != before+4 {
		t.Fatalf("files claiming a fetch in the future: %v, %d requests (want 4)", err, up.total()-before)
	}
}

// Two creates on a cold machine while Intel is down: the second learns of
// the first's failure instead of asking Intel again after it.
func TestOwnerCollateralSharesAFailure(t *testing.T) {
	raw, _, _ := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	up := &slowPCS{f: f, delay: 200 * time.Millisecond, asked: map[string]int{}}
	down := errors.New("PCS unreachable")
	up.fail.Store(&down)
	dir := t.TempDir()
	errs := concurrently(2, func() error {
		_, _, err := NewCollateralCacheIn(dir, up, time.Hour).at(func() time.Time { return hwTime }).GetContext(context.Background(), f.urlTCB)
		return err
	})
	for i, err := range errs {
		if err == nil {
			t.Fatalf("create %d had collateral while Intel was down", i)
		}
	}
	if up.count(f.urlTCB) != 1 {
		t.Errorf("Intel asked %d times, want 1", up.count(f.urlTCB))
	}
}

const childEnv = "ATTEST_COLLATERAL_CHILD"

// Separate trajrl processes on one machine, against one PCS over HTTP: one
// request per response for all of them.
func TestOwnerCollateralAcrossProcesses(t *testing.T) {
	raw, _, _ := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		u := r.URL.Query().Get("u")
		asked[u]++
		h, body, err := f.Get(u)
		mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		for k, v := range h {
			w.Header()[k] = v
		}
		w.Write(body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	urls := strings.Join([]string{f.urlTCB, f.urlQE, f.urlPckCRL, f.urlRootCRL}, " ")
	const n = 20
	errs := concurrently(n, func() error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOwnerCollateralChild$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s|%s|%s", childEnv, dir, srv.URL, urls))
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "child ok") {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	})
	for i, err := range errs {
		if err != nil {
			t.Fatalf("process %d: %v", i, err)
		}
	}
	for _, u := range strings.Fields(urls) {
		if asked[u] != 1 {
			t.Errorf("%s fetched %d times by %d processes, want 1", u, asked[u], n)
		}
	}
}

func TestOwnerCollateralChild(t *testing.T) {
	arg := os.Getenv(childEnv)
	if arg == "" {
		t.Skip("run by TestOwnerCollateralAcrossProcesses")
	}
	parts := strings.SplitN(arg, "|", 3)
	g := NewCollateralCacheIn(parts[0], pcsClient{parts[1]}, time.Hour).at(func() time.Time { return hwTime })
	for _, u := range strings.Fields(parts[2]) {
		if _, _, err := g.GetContext(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("child ok")
}
