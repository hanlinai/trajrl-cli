package attest

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	"github.com/google/go-tdx-guest/verify/trust"
)

// KeepFresh fetches every response the cache holds again each every, in the background, so that a verification
// finds a copy fetched within the refresh period and does not wait for Intel. It starts with the URLs listed in
// file (one per line, written by an earlier run; "" for none) and those every TDX verification asks for, and
// writes the list back within keepFreshLook of a new URL. A response replaces the cached one only if Intel's nextUpdate is still
// ahead; a failed fetch leaves the cache as it was, to be judged by the verification as before. It returns when
// ctx ends.
func (c *CollateralCache) KeepFresh(ctx context.Context, every time.Duration, file string) {
	urls := []string{pcs.QeIdentityURL(), pcs.PckCrlURL("platform"), pcs.PckCrlURL("processor"), "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"}
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			for _, u := range strings.Fields(string(b)) {
				if strings.HasPrefix(u, "https://") && !slices.Contains(urls, u) && len(urls) < maxEntries {
					urls = append(urls, u)
				}
			}
		}
	}
	var last time.Time
	written := ""
	for {
		if time.Since(last) >= every {
			last = time.Now()
			var wg sync.WaitGroup
			for _, u := range urls {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c.refetch(ctx, u)
				}()
			}
			wg.Wait()
		}
		c.mu.Lock()
		for u := range c.entries {
			if !slices.Contains(urls, u) {
				urls = append(urls, u)
			}
		}
		c.mu.Unlock()
		if list := strings.Join(urls, "\n") + "\n"; file != "" && list != written {
			if os.WriteFile(file, []byte(list), 0o600) == nil {
				written = list
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(every, keepFreshLook)):
		}
	}
}

const keepFreshLook = 30 * time.Second

func (c *CollateralCache) refetch(ctx context.Context, url string) {
	began := time.Now()
	h, b, err := trust.GetWith(ctx, c.upstream, url)
	if err != nil {
		c.errors.Add(1)
		return
	}
	next, ok := nextUpdate(b)
	if !ok || !began.Before(next) {
		return
	}
	e, done := c.entry(url)
	defer done()
	select {
	case e.lock <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-e.lock }()
	if e.valid && !e.fetched.Before(began) {
		return
	}
	e.header, e.body, e.fetched, e.nextUpdate, e.retryAt, e.valid = h, b, began, next, time.Time{}, true
	c.keep(url, e)
}
