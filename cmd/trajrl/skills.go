package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// skillFS holds the skills trajrl carries for coding agents (#123): one
// directory each, skills/NAME/SKILL.md, in the layout Claude Code reads
// from ~/.claude/skills.
//
//go:embed skills
var skillFS embed.FS

// skill is one embedded skill.
type skill struct {
	Name, Description string
	Body              []byte
}

// skills are the embedded skills, by name.
func skills() ([]skill, error) {
	ents, err := fs.ReadDir(skillFS, "skills")
	if err != nil {
		return nil, err
	}
	var out []skill
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		b, err := skillFS.ReadFile(path.Join("skills", e.Name(), "SKILL.md"))
		if err != nil {
			return nil, err
		}
		s, err := parseSkill(b)
		if err != nil {
			return nil, fmt.Errorf("skill %s: %w", e.Name(), err)
		}
		if s.Name != e.Name() {
			return nil, fmt.Errorf("skill %s is named %q in its SKILL.md", e.Name(), s.Name)
		}
		out = append(out, s)
	}
	return out, nil
}

// parseSkill reads a SKILL.md's front matter: name and description.
func parseSkill(b []byte) (skill, error) {
	s := skill{Body: b}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.HasPrefix(text, "---\n") {
		return s, errors.New("no front matter")
	}
	head, _, ok := strings.Cut(text[4:], "\n---\n")
	if !ok {
		return s, errors.New("the front matter does not end")
	}
	for _, line := range strings.Split(head, "\n") {
		k, v, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(k) {
		case "name":
			s.Name = strings.TrimSpace(v)
		case "description":
			s.Description = strings.TrimSpace(v)
		}
	}
	if s.Name == "" || s.Description == "" {
		return s, errors.New("the front matter lacks a name or a description")
	}
	return s, nil
}

// defaultSkillDirs is where agents read a user's skills: Claude Code the
// first, Codex and Pi the second.
func defaultSkillDirs() []string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return nil
	}
	return []string{filepath.Join(home, ".claude", "skills"), filepath.Join(home, ".agents", "skills")}
}

// shipped says if b is a SKILL.md some trajrl carried, as it was:
// skills/shipped.txt has the SHA-256 of each. A copy that is not one of them
// was changed by its user.
func shipped(b []byte) bool {
	list, _ := skillFS.ReadFile("skills/shipped.txt")
	return slices.Contains(strings.Fields(string(list)), fmt.Sprintf("%x", sha256.Sum256(b)))
}

// refreshSkills brings the installed skills that are an earlier trajrl's to
// this one's. It installs none, and leaves one its user changed.
func refreshSkills() {
	all, err := skills()
	if err != nil {
		return
	}
	for _, dir := range defaultSkillDirs() {
		for _, s := range all {
			p := filepath.Join(dir, s.Name, "SKILL.md")
			if old, err := os.ReadFile(p); err == nil && !bytes.Equal(old, s.Body) && shipped(old) {
				writeSkill(p, s.Body)
			}
		}
	}
}

// writeSkill replaces p whole: an agent may be reading it.
func writeSkill(p string, body []byte) error {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".skill-*")
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	err = errors.Join(err, f.Chmod(0o644), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// skillsCmd is "skills list | show NAME | install [-dir DIR] [-force]".
func skillsCmd(args []string) int {
	usage := func() int {
		return fail(2, "usage: %s skills list | show NAME | install [-dir DIR] [-force] [NAME...]", prog)
	}
	if len(args) < 2 {
		return usage()
	}
	all, err := skills()
	if err != nil {
		return fail(1, "%v", err)
	}
	switch args[1] {
	case "list", "ls":
		if len(args) != 2 {
			return usage()
		}
		for _, s := range all {
			fmt.Printf("%-16s  %s\n", s.Name, s.Description)
		}
		return 0
	case "show":
		if len(args) != 3 {
			return usage()
		}
		for _, s := range all {
			if s.Name == args[2] {
				os.Stdout.Write(s.Body)
				return 0
			}
		}
		return fail(1, "no skill %q (%s skills list)", args[2], prog)
	case "install":
		return skillsInstall(args[2:], all)
	}
	return usage()
}

// skillsInstall writes DIR/NAME/SKILL.md for each skill asked for (all of
// them by default), in every default directory unless one is given. A SKILL.md
// there already that its user changed is refused, and nothing is written,
// unless -force.
func skillsInstall(args []string, all []skill) int {
	fl := flag.NewFlagSet(prog+" skills install", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	dir := fl.String("dir", "", "the skills directory")
	force := fl.Bool("force", false, "replace a SKILL.md that differs")
	if err := fl.Parse(args); err != nil {
		return fail(2, "skills install: %v\nusage: %s skills install [-dir DIR] [-force] [NAME...]", err, prog)
	}
	want := all
	if fl.NArg() > 0 {
		want = nil
		for _, n := range fl.Args() {
			found := false
			for _, s := range all {
				if s.Name == n {
					want, found = append(want, s), true
				}
			}
			if !found {
				return fail(1, "no skill %q (%s skills list)", n, prog)
			}
		}
	}
	dirs := defaultSkillDirs()
	if *dir != "" {
		dirs = []string{*dir}
	}
	if len(dirs) == 0 {
		return fail(1, "there is no home directory to install into: set HOME, or give -dir DIR")
	}
	type place struct {
		path string
		body []byte
	}
	var places []place
	for _, d := range dirs {
		for _, s := range want {
			places = append(places, place{filepath.Join(d, s.Name, "SKILL.md"), s.Body})
		}
	}
	var differ []string
	for _, p := range places {
		old, err := os.ReadFile(p.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return fail(1, "%v", err)
		case !bytes.Equal(old, p.body) && !shipped(old):
			differ = append(differ, p.path)
		}
	}
	if len(differ) > 0 && !*force {
		return fail(1, "not installed: these differ from trajrl's and would be replaced:\n  %s\n(-force replaces them)", strings.Join(differ, "\n  "))
	}
	for _, p := range places {
		if old, err := os.ReadFile(p.path); err == nil && bytes.Equal(old, p.body) {
			fmt.Printf("%s: already installed\n", p.path)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p.path), 0o755); err != nil {
			return fail(1, "%v", err)
		}
		if err := writeSkill(p.path, p.body); err != nil {
			return fail(1, "%v", err)
		}
		fmt.Printf("%s: installed\n", p.path)
	}
	return 0
}
