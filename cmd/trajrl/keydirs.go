package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/hanlinai/trajrl-cli/internal/cli/keycmd"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

const keyDirEnv = "SBXKEY_DIR"

// ownKeyDir is where the key file is when nothing names a directory.
var ownKeyDir = ""

func keyDirsPath() string { return filepath.Join(dir(), "key-dirs.json") }

func usedKeyDirs() (dirs []string) {
	if b, err := os.ReadFile(keyDirsPath()); err == nil {
		json.Unmarshal(b, &dirs)
	}
	return dirs
}

func rememberKeyDir(d string) {
	if d == ownKeyDir || slices.Contains(usedKeyDirs(), d) || os.MkdirAll(dir(), 0o700) != nil {
		return
	}
	done, err := ownerkey.Lock(keyDirsPath() + ".lock")
	if err != nil {
		return
	}
	defer done()
	dirs := usedKeyDirs()
	if slices.Contains(dirs, d) {
		return
	}
	b, err := json.Marshal(append(dirs, d))
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir(), "key-dirs")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err == nil && tmp.Close() == nil {
		os.Rename(tmp.Name(), keyDirsPath())
	}
}

func allKeyDirs() []string { return append([]string{ownKeyDir}, usedKeyDirs()...) }

// keyDirOf is the directory whose record has the sandbox (with id, if it
// is not ""), "" if none has. Of several the one with the latest record: a
// name is one sandbox at a time, so an older record is of one that is gone.
func keyDirOf(name, id string) (dir string) {
	if !ownerkey.ValidName(name) {
		return ""
	}
	var latest time.Time
	for _, d := range append([]string{keycmd.DefaultDir()}, allKeyDirs()...) {
		st, err := ownerkey.OpenState(filepath.Join(d, "sandboxes.json"), filepath.Join(d, "known_hosts"))
		if err != nil {
			continue
		}
		if r := st.ByName(name); r != nil && (id == "" || r.ID == id) && (dir == "" || r.Updated.After(latest)) {
			dir, latest = d, r.Updated
		}
	}
	return dir
}

// recordDir is your own directory if it holds a record of sandboxes, or the first of the others that does; "" if none does.
func recordDir() string {
	for _, d := range allKeyDirs() {
		if _, err := os.Stat(filepath.Join(d, "sandboxes.json")); err == nil {
			return d
		}
	}
	return ""
}

// subcommands is how many words after the command are not a sandbox's name; -1: none is.
var subcommands = map[string]int{"new": -1, "proxy": -1, "key": -1, "recovery-key": -1, "policy": -1, "skills": -1, "auth": -1,
	"keys": 1, "share": 1, "backup": 1, "snapshot": 1, "entry": 1}

var dirCommands = []string{"key", "new", "start", "restart", "unlock", "keep", "restore", "rename", "known-hosts", "keys", "recovery-key"}

func givenDir(args []string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, v, has := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if name != "dir" {
			continue
		}
		if !has && i+1 < len(args) {
			v = args[i+1]
		}
		return v
	}
	return ""
}

// valueFlags are the flags of the commands above whose value is the next word.
var valueFlags = strings.Fields(`accept-newer accept-older accept-shape addr agent agent-provider authorized-keys connect cwd dir domain e entry entry-key env from
	host i id image known-host mode name owner-key passphrase-cmd passphrase-file pin pins policy prompt prompt-file record registry-auth
	sandbox save-refused-quote setup-script shape sign-with ssh ssh-known-hosts timeout to wait`)

// sandboxOf is the sandbox the command is about: the one it names, or for
// ssh, exec and cp without one the shell's current sandbox; "" if none.
func sandboxOf(args []string) string {
	skip := subcommands[args[0]]
	var pos []string
	for i := 1; i < len(args) && args[i] != "--"; i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			pos = append(pos, a)
			continue
		}
		flag, v, has := strings.Cut(strings.TrimPrefix(a[1:], "-"), "=")
		if !has && slices.Contains(valueFlags, flag) && i+1 < len(args) {
			i++
			v = args[i]
		}
		if flag == "sandbox" && args[0] == "keys" || flag == "name" && args[0] == "verify" {
			return v
		}
	}
	name := ""
	switch {
	case args[0] == "cp":
		if len(pos) != 2 {
			return ""
		}
		var ok bool
		if _, name, _, _, ok = cpPlan(pos[0], pos[1], runtime.GOOS); !ok {
			return ""
		}
	case args[0] == "keys" && (len(pos) == 0 || pos[0] != "sync"):
		return ""
	case len(pos) > skip:
		name = pos[skip]
	}
	if name == "" && (args[0] == "ssh" || args[0] == "exec" || args[0] == "cp") {
		return current()
	}
	return name
}

// useKeyDir settles which key directory this command uses, for it and what
// it starts: $SBXKEY_DIR, -dir, the one whose record has the sandbox the
// command names, or your own.
func useKeyDir(args []string) {
	set := os.Getenv(keyDirEnv)
	os.Unsetenv(keyDirEnv)
	ownKeyDir = keycmd.DefaultDir()
	ownerkey.MirrorsToo = allKeyDirs
	ownerkey.MirrorLock = ""
	defer func() {
		if len(usedKeyDirs()) > 0 {
			ownerkey.MirrorLock = keyDirsPath() + ".lock"
		}
	}()
	use := func(d string) {
		if a, err := filepath.Abs(d); err == nil {
			d = a
		}
		os.Setenv(keyDirEnv, d)
	}
	if len(args) == 0 {
		if set != "" {
			use(set)
		}
		return
	}
	given := ""
	if slices.Contains(dirCommands, args[0]) {
		given = givenDir(args[1:])
	}
	switch {
	case given != "":
		use(given)
		rememberKeyDir(os.Getenv(keyDirEnv))
	case set != "":
		use(set)
		rememberKeyDir(os.Getenv(keyDirEnv))
	case subcommands[args[0]] < 0:
	default:
		name := sandboxOf(args)
		d := keyDirOf(name, "")
		if name == "" && args[0] == "known-hosts" {
			d = recordDir()
		}
		if d != "" && d != ownKeyDir {
			use(d)
		}
	}
}
