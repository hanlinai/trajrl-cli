package attest

import (
	"context"
	"strings"
	"sync/atomic"

	"github.com/google/go-tdx-guest/verify/trust"
)

// A verification that fails because Intel's collateral could not be fetched
// says nothing about the quote, and is not held against the sandbox's
// failure limit: an Intel outage must not lock every sandbox out for the
// failure window after it ends. The broker tells such a failure apart by
// two signs, both required:
//
//   - a fetch from Intel PCS failed during this very verification. The
//     fetches go through PCSGetter, which marks a probe the session put in
//     the verification's context;
//   - the verifier says it could not obtain the collateral (the TDX library
//     reports "unable to receive …").
//
// Each sign alone is not enough: a failed refresh may be covered by a cached
// response and the quote then refused on its merits, and the library's text
// alone is not tied to a fetch. If the library's wording changes, or the
// fetch does not go through PCSGetter, the failure is counted: the limit
// fails closed. A host can make collateral unavailable on purpose (a quote
// naming an FMSPC Intel does not know); what bounds that is one
// verification per sandbox at a time (failures.begin) and the session cap.

type pcsProbe struct{ failed atomic.Bool }

type pcsProbeKey struct{}

func withPCSProbe(ctx context.Context, p *pcsProbe) context.Context {
	return context.WithValue(ctx, pcsProbeKey{}, p)
}

func (p *pcsProbe) collateralUnavailable(err error) bool {
	return p.failed.Load() && strings.Contains(err.Error(), "unable to receive ")
}

func CollateralProbe(ctx context.Context) (context.Context, func(error) bool) {
	p := &pcsProbe{}
	return withPCSProbe(ctx, p), p.collateralUnavailable
}

// PCSGetter wraps the getter collateral is fetched from Intel PCS with (the
// upstream of an attest.CollateralCache), so that the broker knows when a
// verification failed for want of collateral. It changes nothing fetched.
func PCSGetter(upstream trust.HTTPSGetter) trust.HTTPSGetter { return &probingGetter{upstream} }

type probingGetter struct{ up trust.HTTPSGetter }

func (g *probingGetter) Get(url string) (map[string][]string, []byte, error) {
	return g.GetContext(context.Background(), url)
}

func (g *probingGetter) GetContext(ctx context.Context, url string) (map[string][]string, []byte, error) {
	h, b, err := trust.GetWith(ctx, g.up, url)
	if err != nil {
		g.SharedFailure(ctx)
	}
	return h, b, err
}

func (g *probingGetter) SharedFailure(ctx context.Context) {
	if p, ok := ctx.Value(pcsProbeKey{}).(*pcsProbe); ok {
		p.failed.Store(true)
	}
}
