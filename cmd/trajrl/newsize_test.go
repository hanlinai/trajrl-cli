package main

import "testing"

// A CPU size given to new takes the launch policies as new without a size does: only a GPU size goes without them.
func TestNewCPUSizeTakesPolicies(t *testing.T) {
	if len(publishedPolicies()) == 0 {
		t.Skip("this build carries no published launch policy")
	}
	e := bootEntry(t)
	newHome(t, e)
	_, errs, code := trajrl(t, "", "new", "-y", "web", "--size", "small")
	if got, _ := policies(); len(got) == 0 {
		t.Fatalf("new -y web --size small took no launch policy: %d %q", code, errs)
	}
}
