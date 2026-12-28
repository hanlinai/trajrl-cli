package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func TestPBTACommandUsesTheKeyDirectoryOfItsSandbox(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACEWlM6xq1y3+MeRi33en6P1BAlr/GMUqMCjVoUVA4n"
	names := []string{"web", "db", "bot", "init", "sync"}
	keys := []string{key, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9A"}
	for _, e := range []string{"HOME", "XDG_CONFIG_HOME", "TRAJRL_DIR", keyDirEnv} {
		t.Setenv(e, os.Getenv(e))
	}
	defer func() { ownerkey.MirrorsToo, ownerkey.MirrorLock = func() []string { return nil }, "" }()
	rapid.Check(t, func(rt *rapid.T) {
		root := t.TempDir()
		os.Setenv("HOME", root)
		os.Setenv("XDG_CONFIG_HOME", root)
		os.Setenv("TRAJRL_DIR", filepath.Join(root, "trajrl"))
		dirs := []string{filepath.Join(root, "sbxkey"), filepath.Join(root, "agent"), filepath.Join(root, "bot dir")}
		known := []int{0}
		has, clock := make([]map[string]int, len(dirs)), 0
		for _, d := range dirs {
			if err := os.MkdirAll(d, 0o700); err != nil {
				rt.Fatal(err)
			}
		}
		put := func(i int, name string, there bool) {
			if has[i] == nil {
				has[i] = map[string]int{}
			}
			if clock++; there {
				has[i][name] = clock
			} else {
				delete(has[i], name)
			}
			box := map[string]any{}
			for n, at := range has[i] {
				id := "sbx-" + strings.Repeat(string(rune('a'+i)), 15) + string("01234"[slices.Index(names, n)])
				box[id] = map[string]any{"id": id, "name": n, "ssh_host_key": keys[i], "updated": time.Unix(int64(at), 0).UTC()}
			}
			b, _ := json.Marshal(map[string]any{"sandboxes": box, "domain": "sbx.example"})
			os.MkdirAll(dirs[i], 0o700)
			if err := os.WriteFile(filepath.Join(dirs[i], "sandboxes.json"), b, 0o600); err != nil {
				rt.Fatal(err)
			}
		}
		latest := func(known []int, name string) int {
			at := -1
			for _, j := range known {
				if has[j][name] > 0 && (at < 0 || has[j][name] > has[at][name]) {
					at = j
				}
			}
			return at
		}
		for range rapid.IntRange(1, 10).Draw(rt, "commands") {
			i, name := rapid.IntRange(0, 2).Draw(rt, "dir"), rapid.SampledFrom(names).Draw(rt, "name")
			put(i, name, rapid.IntRange(0, 3).Draw(rt, "there") > 0)
			at, name := rapid.IntRange(0, 2).Draw(rt, "used"), rapid.SampledFrom(names).Draw(rt, "of")
			other := rapid.SampledFrom(names).Draw(rt, "a word that is no sandbox here")
			setCurrent(name)
			how := rapid.SampledFrom([]string{"plain", "plain", "plain", "flag", "flag=", "env"}).Draw(rt, "how")
			os.Unsetenv(keyDirEnv)
			args := rapid.SampledFrom([][]string{{"unlock", name}, {"verify", name, "-owner"}, {"restart", name}, {"known-hosts", name}, {"known-hosts"}, {"rm", name, "--yes"},
				{"cp", name + ":/etc/hosts", "."}, {"exec", name, "--", "echo", "db"}, {"key", "init"}, {"keys", "sync", name}, {"share", "ssh", name, "alice"},
				{"exec", "--", "echo", other}, {"ssh"}, {"ssh", "--", other}, {"ssh", name}, {"cp", other, ":/root/x"}, {"cp", ":/etc/hosts", other},
				{"cp", other, name + ":/root/x"}, {"cp", name + ":/etc/hosts", other}, {"cp", "-mode", other, other, name + ":/x"}, {"exec", "-cwd", other, name, "--", "ls"},
				{"exec", "--env=" + other, "-e", other, "--", "ls"}, {"start", "-passphrase-file", other, name}, {"verify", "-passphrase-cmd", other, "-owner", name},
				{"verify", name, "--json", "-policy", other}, {"unlock", "-first-boot", name}, {"keys", "add", "-sandbox", name, other}, {"keys", "add", other}, {"rename", name, other}}).Draw(rt, "command")
			takesDir := slices.Contains(dirCommands, args[0])
			switch {
			case how == "flag" && takesDir:
				args = append([]string{args[0], "-dir", dirs[at]}, args[1:]...)
			case how == "flag=" && takesDir:
				args = append([]string{args[0], "--dir=" + dirs[at]}, args[1:]...)
			case how == "env":
				os.Setenv(keyDirEnv, dirs[at])
			default:
				how, at = "plain", 0
				if args[0] != "key" && !(args[0] == "keys" && args[1] == "add" && args[2] == other) {
					at = max(0, latest(known, name))
				}
				if len(args) == 1 && args[0] == "known-hosts" {
					at = max(0, slices.IndexFunc(known, func(j int) bool { return has[j] != nil }))
					at = known[at]
				}
			}
			if !slices.Contains(known, at) {
				known = append(known, at)
			}
			useKeyDir(args)
			if got := keycmdDir(); got != dirs[at] {
				rt.Fatalf("%s %q: %s, not %s (records %v, known %v)", how, args, got, dirs[at], has, known)
			}
			st, err := ownerState()
			if err != nil {
				rt.Fatal(err)
			}
			mirror := filepath.Join(root, ".ssh", "sbx_known_hosts")
			if _, err := st.WriteSSHMirror(mirror, st.Domain()); err != nil {
				rt.Fatal(err)
			}
			b, _ := os.ReadFile(mirror)
			for _, n := range names {
				want, line := 0, ""
				if j := latest(known, n); j >= 0 {
					want, line = 1, n+".sbx.example "+keys[j]+"\n"
				}
				if got := strings.Count("\n"+string(b), "\n"+n+".sbx.example "); got != want || !strings.Contains(string(b), line) {
					rt.Fatalf("%s: known %v, records %v; the file ssh reads has it %d times, wanted %q:\n%s", n, known, has, got, line, b)
				}
			}
		}
	})
}

func keycmdDir() string {
	if d := os.Getenv(keyDirEnv); d != "" {
		return d
	}
	return ownKeyDir
}

func TestPBTKeyDirectoriesUsedAtOnceAreAllRemembered(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		t.Setenv("TRAJRL_DIR", t.TempDir())
		n, again := rapid.IntRange(2, 12).Draw(rt, "directories"), rapid.IntRange(1, 3).Draw(rt, "times each")
		var all sync.WaitGroup
		var want []string
		for i := range n {
			d := fmt.Sprint("/keys/", i)
			want = append(want, d)
			for range again {
				all.Go(func() { rememberKeyDir(d) })
			}
		}
		all.Wait()
		got := usedKeyDirs()
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			rt.Fatalf("remembered %q of %q", got, want)
		}
	})
}
