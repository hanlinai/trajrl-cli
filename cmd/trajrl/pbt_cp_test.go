package main

import (
	"path"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func TestPBTCpDirection(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		name := rapid.OneOf(rapid.StringMatching(`[a-z][a-z0-9-]{1,8}`), rapid.Just("")).Draw(rt, "name")
		rp := rapid.StringMatching(`(/[A-Za-z0-9 ._-]{1,8}){1,4}/?`).Draw(rt, "remotePath")
		remote := name + ":" + rp
		goos := rapid.SampledFrom([]string{"windows", "linux", "darwin"}).Draw(rt, "goos")
		locals := []*rapid.Generator[string]{
			rapid.StringMatching(`(\.\.?/)?[A-Za-z0-9 ._-]{1,8}(/[A-Za-z0-9 ._-]{1,8}){0,3}`),
			rapid.StringMatching(`(/[A-Za-z0-9 ._-]{1,8}){1,4}`),
			rapid.Just("-"),
		}
		if goos == "windows" {
			locals = append(locals,
				rapid.StringMatching(`[A-Za-z]:(/[A-Za-z0-9 ._-]{1,8}){1,4}`),
				rapid.StringMatching(`[A-Za-z]:(\\[A-Za-z0-9 ._-]{1,8}){1,4}`),
				rapid.StringMatching(`[A-Za-z0-9._-]{1,8}(\\[A-Za-z0-9 ._-]{1,8}){1,3}`))
		}
		local := rapid.OneOf(locals...).Draw(rt, "local")
		wantP := path.Clean(rp)

		in, n, p, l, ok := cpPlan(remote, local, goos)
		if !ok || in || n != name || p != wantP || l != local {
			rt.Fatalf("cp %q %q on %s: in=%v name=%q path=%q local=%q ok=%v; want a download of %q from %q to %q", remote, local, goos, in, n, p, l, ok, wantP, name, local)
		}
		if strings.HasSuffix(rp, "/") && wantP != "/" {
			wantP += "/"
		}
		in, n, p, l, ok = cpPlan(local, remote, goos)
		if !ok || !in || n != name || p != wantP || l != local {
			rt.Fatalf("cp %q %q on %s: in=%v name=%q path=%q local=%q ok=%v; want an upload of %q to %q at %q", local, remote, goos, in, n, p, l, ok, local, name, wantP)
		}
	})
}
