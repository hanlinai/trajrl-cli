package attest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A PCS whose first answer never comes: the request hangs until the client
// gives up on it. The getter must cut that attempt and ask again within its
// limit, instead of spending the whole limit on it.
func TestBoundedGetterRetriesAHungRequest(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		w.Write([]byte("collateral"))
	}))
	defer srv.Close()
	const limit = 2 * time.Second
	g := boundedGetter(limit, limit/5)
	start := time.Now()
	_, body, err := g.Get(srv.URL)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("after %v: %v (%d requests)", took, err, n.Load())
	}
	if string(body) != "collateral" || took >= limit {
		t.Fatalf("%q after %v", body, took)
	}
	t.Logf("hung first request, answered on request %d after %v (limit %v)", n.Load(), took, limit)
}

// The limit holds against a PCS that never answers, and a caller's own
// shorter deadline holds too.
func TestBoundedGetterLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer srv.Close()
	start := time.Now()
	if _, _, err := boundedGetter(time.Second, 300*time.Millisecond).Get(srv.URL); err == nil {
		t.Fatal("a PCS that never answers gave an answer")
	}
	if d := time.Since(start); d < time.Second || d > 1500*time.Millisecond {
		t.Errorf("gave up after %v, limit 1s", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, _, err := boundedGetter(time.Second, 300*time.Millisecond).(interface {
		GetContext(context.Context, string) (map[string][]string, []byte, error)
	}).GetContext(ctx, srv.URL); err == nil {
		t.Fatal("no error past the caller's deadline")
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("ran %v past a 200 ms deadline", d)
	}
	srv.CloseClientConnections()
}

// hangOnce leaves the first request for one URL unanswered until the caller
// gives up on it, and hands the rest to the fake PKI.
type hangOnce struct {
	f    *fakePKI
	url  string
	hung atomic.Bool
}

func (h *hangOnce) Get(u string) (map[string][]string, []byte, error) {
	return h.GetContext(context.Background(), u)
}

func (h *hangOnce) GetContext(ctx context.Context, u string) (map[string][]string, []byte, error) {
	if u == h.url && h.hung.CompareAndSwap(false, true) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	return h.f.Get(u)
}

// The owner's verification of a TD's quote survives one QE identity request
// that never gets an answer.
func TestVerifyWithAHungQEIdentityRequest(t *testing.T) {
	raw, pol, rd := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	v := f.verifier(pol)
	v.getter = &retryGetter{total: 2 * time.Second, attempt: 400 * time.Millisecond, getter: &hangOnce{f: f, url: f.urlQE}}
	start := time.Now()
	if _, err := v.Verify(context.Background(), f.quote(nil), rd, hwSandboxID); err != nil {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
	t.Logf("verified after %v, QE identity asked %d times", time.Since(start), 1+strings.Count(strings.Join(f.fetched, " "), f.urlQE))
}
