package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hanlinai/trajrl-cli/internal/cli/clierr"
	"github.com/hanlinai/trajrl-cli/internal/ownerkey"
)

func newName() string {
	b := make([]byte, 3)
	rand.Read(b)
	return "box-" + hex.EncodeToString(b)
}

func currentFile() (string, string) {
	id, stamp := sessionKey()
	if id == "" {
		return "", ""
	}
	return filepath.Join(dir(), "current", id), stamp
}

func setCurrent(name string) {
	f, stamp := currentFile()
	if f == "" || os.MkdirAll(filepath.Dir(f), 0o700) != nil {
		return
	}
	tmp := f + ".new"
	if os.WriteFile(tmp, []byte(stamp+"\n"+name+"\n"), 0o600) == nil {
		os.Rename(tmp, f)
	}
}

func current() string {
	f, stamp := currentFile()
	if f == "" {
		return ""
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return ""
	}
	got, name, _ := strings.Cut(string(b), "\n")
	name = strings.TrimSpace(name)
	if got != stamp || !ownerkey.ValidName(name) {
		return ""
	}
	return name
}

func currentOrExit() string {
	name := current()
	if name == "" {
		os.Exit(failNext(clierr.Usage, prog+" new", "no sandbox given and none current in this shell: create one with %s new, or give its name", prog))
	}
	fmt.Fprintf(os.Stderr, "using %s (current in this shell)\n", name)
	return name
}
