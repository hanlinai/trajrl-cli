package attest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowPCS hands every request to the fake PKI after a pause, one at a time
// for the fake's sake, and counts requests per URL.
type slowPCS struct {
	f     *fakePKI
	delay time.Duration
	fail  atomic.Pointer[error]
	mu    sync.Mutex
	asked map[string]int
}

func (s *slowPCS) Get(u string) (map[string][]string, []byte, error) {
	time.Sleep(s.delay)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked[u]++
	if p := s.fail.Load(); p != nil {
		return nil, nil, *p
	}
	return s.f.Get(u)
}

func (s *slowPCS) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.asked {
		n += c
	}
	return n
}

func concurrently(n int, fn func() error) []error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = fn()
		}()
	}
	wg.Wait()
	return errs
}

// A burst of verifications on a cold cache asks Intel once per response,
// not once per verification.
func TestCollateralCacheColdBurstFetchesOnce(t *testing.T) {
	raw, pol, rd := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	up := &slowPCS{f: f, delay: 20 * time.Millisecond, asked: map[string]int{}}
	cache := NewCollateralCache(up, time.Hour)
	quote := f.quote(nil)
	const n = 60
	errs := concurrently(n, func() error {
		v := f.verifier(pol)
		v.getter, v.Collateral = nil, cache
		_, err := v.Verify(context.Background(), quote, rd, hwSandboxID)
		return err
	})
	for i, err := range errs {
		if err != nil {
			t.Fatalf("verification %d: %v", i, err)
		}
	}
	for _, u := range []string{f.urlTCB, f.urlQE, f.urlPckCRL, f.urlRootCRL} {
		if up.asked[u] != 1 {
			t.Errorf("%s fetched %d times for %d concurrent verifications, want 1", u, up.asked[u], n)
		}
	}
	t.Logf("%d concurrent verifications: %d requests", n, up.total())
}

// Callers waiting on a fetch that fails share its failure instead of each
// asking Intel again in turn, and a waiter gives up when its context ends.
func TestCollateralCacheColdBurstSharesFailure(t *testing.T) {
	raw, _, _ := hwPolicy(t)
	f := newFakePKI(t, raw, hwCollat, hwTime).allCurrent()
	up := &slowPCS{f: f, delay: 50 * time.Millisecond, asked: map[string]int{}}
	down := errors.New("PCS unreachable")
	up.fail.Store(&down)
	g := NewCollateralCache(up, time.Hour).at(func() time.Time { return hwTime })
	const n = 20
	start := time.Now()
	errs := concurrently(n, func() error {
		_, _, err := g.GetContext(context.Background(), f.urlTCB)
		return err
	})
	for i, err := range errs {
		if !errors.Is(err, down) {
			t.Fatalf("caller %d: %v, want the fetch's failure", i, err)
		}
	}
	if up.asked[f.urlTCB] != 1 {
		t.Errorf("Intel asked %d times for %d waiting callers, want 1", up.asked[f.urlTCB], n)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the burst took %v: waiters fetched one after another", d)
	}

	up.delay = time.Second
	go g.GetContext(context.Background(), f.urlQE)
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if _, _, err := g.GetContext(ctx, f.urlQE); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a waiter whose context ended: %v", err)
	}
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Errorf("a waiter whose context ended waited %v for another's fetch", d)
	}
}
