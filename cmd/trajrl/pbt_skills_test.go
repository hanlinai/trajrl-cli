package main

import (
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// Whatever is in the agents' skill directories, after any command a skill that
// some trajrl carried is this one's, one its user changed is as it was, and one
// that was not installed is not there. An install then puts every skill in both
// directories, or changes nothing because of one its user changed.
func TestPBTInstalledSkillsFollowTheProgram(t *testing.T) {
	h := newHome(t, nil)
	earlier, err := os.ReadFile("testdata/skill-v0.7.25.md")
	if err != nil {
		t.Fatal(err)
	}
	all, err := skills()
	if err != nil {
		t.Fatal(err)
	}
	type copyOf struct{ dir, name string }
	rapid.Check(t, func(rt *rapid.T) {
		want, before, changed := map[copyOf]string{}, map[copyOf]string{}, false
		for _, d := range []string{".claude", ".agents"} {
			os.RemoveAll(filepath.Join(h.dir, "home", d))
			for _, s := range all {
				at := copyOf{filepath.Join(h.dir, "home", d, "skills", s.Name), s.Name}
				has, after := "", string(s.Body)
				switch rapid.SampledFrom([]string{"none", "earlier", "this", "changed"}).Draw(rt, d+" "+s.Name) {
				case "none":
					after = ""
				case "earlier":
					has = string(earlier)
				case "this":
					has = after
				case "changed":
					base := rapid.SampledFrom([]string{string(earlier), string(s.Body), ""}).Draw(rt, "base")
					cut := rapid.IntRange(0, len(base)).Draw(rt, "cut")
					has = base[:cut] + rapid.StringMatching(`[a-z ]{1,20}`).Draw(rt, "words") + base[cut:]
					after, changed = has, true
				}
				before[at], want[at] = has, after
				if has != "" {
					os.MkdirAll(at.dir, 0o755)
					os.WriteFile(filepath.Join(at.dir, "SKILL.md"), []byte(has), 0o644)
				}
			}
		}
		look := func(when string, want map[copyOf]string) {
			for at, w := range want {
				ents, _ := os.ReadDir(at.dir)
				b, _ := os.ReadFile(filepath.Join(at.dir, "SKILL.md"))
				if string(b) != w || len(ents) > 1 {
					rt.Fatalf("%s: %s has %d bytes in %d files, want %d bytes", when, at.dir, len(b), len(ents), len(w))
				}
			}
		}
		install := rapid.Bool().Draw(rt, "install")
		if !install {
			trajrl(t, "", "version")
			look("after a command", want)
			return
		}
		_, _, code := trajrl(t, "", "skills", "install")
		if (code != 0) != changed {
			rt.Fatalf("install exits %d, with a changed copy there: %v", code, changed)
		}
		if changed {
			look("after a refused install", before)
			return
		}
		for at := range want {
			for _, s := range all {
				if s.Name == at.name {
					want[at] = string(s.Body)
				}
			}
		}
		look("after an install", want)
	})
}

// Every skill this trajrl carries is in shipped.txt, so a later one knows it as
// its own: add its SHA-256 there when its text changes.
func TestSkillsAreListedAsShipped(t *testing.T) {
	all, err := skills()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if !shipped(s.Body) {
			t.Errorf("skills/shipped.txt lacks %s: run sha256sum on its SKILL.md and add the sum", s.Name)
		}
	}
}

// Without a home directory, or with a relative one, no command touches the folder it runs in.
func TestPBTNoHomeNoSkillWritten(t *testing.T) {
	earlier, err := os.ReadFile("testdata/skill-v0.7.25.md")
	if err != nil {
		t.Fatal(err)
	}
	here := t.TempDir()
	t.Chdir(here)
	for _, d := range []string{".claude", ".agents"} {
		at := filepath.Join(here, d, "skills", "trajrl-sandbox")
		os.MkdirAll(at, 0o755)
		os.WriteFile(filepath.Join(at, "SKILL.md"), earlier, 0o644)
	}
	rapid.Check(t, func(rt *rapid.T) {
		t.Setenv("HOME", rapid.SampledFrom([]string{"", ".", "./", "x/.."}).Draw(rt, "home"))
		refreshSkills()
		if all, err := skills(); err != nil {
			rt.Fatal(err)
		} else if code := skillsInstall(nil, all); code == 0 {
			rt.Fatal("an install without a home directory says it is done")
		}
		for _, d := range []string{".claude", ".agents"} {
			if b, _ := os.ReadFile(filepath.Join(here, d, "skills", "trajrl-sandbox", "SKILL.md")); string(b) != string(earlier) {
				rt.Fatalf("%s was written", d)
			}
		}
	})
}
