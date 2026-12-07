package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanlinai/trajrl-cli/internal/attest"
)

// new with no launch policy anywhere (none given, none added, none carried
// by this build) stops before it asks or does anything, and says why and
// what a launch policy is (#259); with --json, one error object.
func TestNewWithoutAnyPolicy(t *testing.T) {
	if len(publishedPolicies()) > 0 {
		t.Skip("this build carries published launch policies")
	}
	e := bootEntry(t)
	newHome(t, e)
	for _, args := range [][]string{{"new", "web"}, {"new", "-y", "web", "--size", "small"}} {
		out, errs, code := trajrl(t, "1\ny\n", args...)
		if code != 1 || out != "" {
			t.Fatalf("trajrl %q: %d %q %q", args, code, out, errs)
		}
		for _, w := range []string{"A launch policy lists the measurements", "trajrl: cannot create a sandbox yet", "TrajRL has not published them yet", "trajrl policy add FILE"} {
			if !strings.Contains(errs, w) {
				t.Errorf("trajrl %q: no %q in %q", args, w, errs)
			}
		}
		for _, asked := range []string{"Image:", "disk key", "[Y/n]"} {
			if strings.Contains(errs, asked) {
				t.Errorf("trajrl %q asked %q before saying it cannot: %q", args, asked, errs)
			}
		}
	}
	out, errs, code := trajrl(t, "", "new", "web", "--json")
	var e1 struct {
		Error string `json:"error"`
		Code  int    `json:"code"`
	}
	if code != 1 || out != "" || json.Unmarshal([]byte(errs), &e1) != nil || e1.Code != 1 || !strings.HasPrefix(e1.Error, "cannot create a sandbox yet") {
		t.Fatalf("new --json: %d %q %q", code, out, errs)
	}
	if execs, conns := e.seen(); conns != 0 {
		t.Fatalf("the entry point was reached: %q", execs)
	}

	// -policy, or one in the policy directory: past this check.
	if _, errs, _ := trajrl(t, "", "new", "web", "-policy", "/nonexistent/p.json"); strings.Contains(errs, "cannot create a sandbox yet") {
		t.Fatalf("new -policy FILE: %q", errs)
	}
	testPolicy(t, filepath.Join(policyDir(), "img.json"), "1")
	if _, errs, _ := trajrl(t, "", "new", "web"); strings.Contains(errs, "cannot create a sandbox yet") {
		t.Fatalf("new with a policy added: %q", errs)
	}
}

// The launch policies this build carries (cmd/trajrl/policies) are taken into
// the policy directory as rev<N>-<model>-<size>.json, each loads as a launch
// policy, and each matches its directory's SHA256SUMS.
func TestCarriedPolicies(t *testing.T) {
	files := publishedPolicies()
	if len(files) == 0 {
		t.Skip("this build carries no published launch policy")
	}
	t.Setenv("TRAJRL_DIR", t.TempDir())
	if err := addPublished(files); err != nil {
		t.Fatal(err)
	}
	got, err := policies()
	if err != nil || len(got) != len(files) {
		t.Fatalf("policy directory after adding %d: %q %v", len(files), got, err)
	}
	for _, f := range files {
		name := strings.ReplaceAll(strings.TrimPrefix(f, "policies/"), "/", "-")
		if _, err := attest.LoadPolicy(filepath.Join(policyDir(), name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		sums, err := published.ReadFile(path.Join(path.Dir(f), "SHA256SUMS"))
		if err != nil {
			t.Fatalf("%s: no SHA256SUMS beside it: %v", f, err)
		}
		b, _ := published.ReadFile(f)
		want := fmt.Sprintf("%x  %s", sha256.Sum256(b), path.Base(f))
		if !strings.Contains("\n"+string(sums), "\n"+want+"\n") {
			t.Errorf("%s: SHA256SUMS has no line %q", f, want)
		}
	}
}

// A policy directory that holds, byte for byte, one of TrajRL's published
// policies of an image revision and size takes the carried policy of the same
// revision and size for another machine model without asking, also without a
// terminal or with --json: a sandbox placed on that hardware must not fail to
// unlock. Sizes the owner does not hold (removed, say) are not added; nor is
// anything for an edited copy under the published name, or for an owner's own
// file named like a published one.
func TestAdoptSameRevisionPolicies(t *testing.T) {
	byKey := map[string][]string{} // rev/size -> carried files, one per model
	for _, f := range publishedPolicies() {
		k := strings.SplitN(strings.TrimPrefix(f, "policies/"), "/", 2)[0] + "/" + path.Base(f)
		byKey[k] = append(byKey[k], f)
	}
	var pair []string
	for _, fs := range byKey {
		if len(fs) > 1 {
			pair = fs
			break
		}
	}
	if pair == nil {
		t.Skip("this build carries no revision and size for more than one machine model")
	}
	held, other := pair[0], pair[1]
	name := func(f string) string { return filepath.Join(policyDir(), publishedName(f)) }

	t.Setenv("TRAJRL_DIR", t.TempDir())
	if err := addPublished([]string{held}); err != nil {
		t.Fatal(err)
	}
	adoptPolicies("unlock", true, false)
	got, _ := policies()
	if !slices.Contains(got, name(other)) {
		t.Errorf("%s was not added beside %s: %q", other, held, got)
	}
	for _, f := range publishedPolicies() {
		if path.Base(f) != path.Base(held) && slices.Contains(got, name(f)) {
			t.Errorf("%s, a size not held, was added: %q", f, got)
		}
	}

	t.Setenv("TRAJRL_DIR", t.TempDir())
	testPolicy(t, name(held), "1") // an edited copy under the published name
	adoptPolicies("unlock", true, false)
	if got, _ := policies(); len(got) != 1 {
		t.Errorf("an edited copy named %s took the carried ones: %q", publishedName(held), got)
	}

	t.Setenv("TRAJRL_DIR", t.TempDir())
	testPolicy(t, filepath.Join(policyDir(), strings.SplitN(publishedName(held), "-", 2)[0]+"-mine-"+path.Base(held)), "1")
	adoptPolicies("unlock", true, false)
	if got, _ := policies(); len(got) != 1 {
		t.Errorf("an owner's own policy named like a published one took the carried ones: %q", got)
	}
}
